//! A client that goes over to another of its sockets while it is connected: because it was told to, or because the one it
//! uses is dead.
const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Connection = @import("Connection.zig");
const Match = @import("../testing/Match.zig");
const Pair = @import("../testing/Pair.zig");
const PeerIds = @import("PeerIds.zig");
const IpAddress = std.Io.net.IpAddress;
const Role = wire.Role;

const home = Pair.homes.get(.client);
/// Where the client's sockets 1 and 2 are.
const mobile: IpAddress = .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 61_000 } };
const cable: IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 9 }, .port = 40_000 } };

/// Two ends in the middle of a match, the client with three sockets. `roams`: it looks for another way by itself.
fn begin(pair: *Pair, roams: bool) !Match {
    var client = Pair.settings(1);
    client.roams = roams;
    try pair.init(.{ .gives_ids = true, .client = client });
    errdefer pair.deinit();
    pair.others = .{ mobile, cable, null };
    try pair.handshake();
    var match: Match = .{};
    try match.play(pair, 60);
    for (std.enums.values(Role)) |role| while (pair.end(role).next() != null) {};
    return match;
}

fn expectShorter(span: time.Span, limit: time.Span) !void {
    if (span.compare(limit) == .lt) return;
    std.debug.print("{d} ns, and {d} ns is the most\n", .{ span.raw(), limit.raw() });
    return error.TooLong;
}

test "a client told to use another socket goes over when that is proven, and the match does not pause" {
    var pair: Pair = undefined;
    var match = try begin(&pair, false);
    defer pair.deinit();
    const client = &pair.client;
    const before = client.peerId().*;
    try client.move(pair.now, &.{ .number = 1 }, .asked);
    // It is only tried yet.
    try expect.equal(@as(u8, 0), client.socketInUse());
    match.came = .initFill(0);
    try match.play(&pair, 120);
    try expect.equal(@as(u8, 1), client.socketInUse());
    try std.testing.expect(pair.server.peerAddress().eql(&mobile));
    // Those of the last 20 ms are under way.
    try std.testing.expect(match.came.get(.server) >= 118 and match.came.get(.client) >= 118);
    for (std.enums.values(Role)) |role| try expectShorter(match.pause.get(role), .literal("40ms"));
    // No id on two ways (RFC 9000 §9.5).
    try std.testing.expect(!client.peerId().eql(&before));
    try std.testing.expect(client.state.path.local_id != .first);
    // What is known of the way was measured there (§9.4).
    for (std.enums.values(Role)) |role| {
        const since = pair.end(role).state.recovery.rtt.since.?;
        try std.testing.expect(time.between(since, pair.now).compare(.literal("1900ms")) == .lt);
    }
    // Each end hears of it once.
    const here = pair.heard(.client, .moved).?.moved;
    try std.testing.expect(here.from.via == 0 and here.to.via == 1 and here.to.address.eql(Pair.homes.getPtrConst(.server)));
    const there = pair.heard(.server, .moved).?.moved;
    try std.testing.expect(there.from.address.eql(&home) and there.to.address.eql(&mobile));
    try match.play(&pair, 300);
    try std.testing.expect(pair.heard(.client, .moved) == null and pair.heard(.server, .moved) == null);
    // The first socket is nobody's any more, and the ids of the way are given up and replaced.
    try std.testing.expect(!client.uses(0) and client.uses(1));
    for (std.enums.values(Role)) |role| {
        try std.testing.expect(!pair.end(role).state.ids.has(.first));
        try expect.equal(@as(usize, PeerIds.max_ids), pair.end(role).state.ids.entries.len());
    }
}

test "a client whose network goes before the server has its ids brings them along by the new way" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    pair.others = .{ mobile, null, null };
    try pair.handshake();
    pair.gives_ids = true;
    try pair.pump();
    pair.loseTo(.server);
    // The server's come, and nothing of the client's from here on.
    try pair.pass(pair.weather.delay);
    pair.loseTo(.server);
    pair.is_dead[0] = true;
    try expect.equal(@as(usize, 1), pair.server.state.ids.entries.len());
    try expect.equal(@as(usize, PeerIds.max_ids), pair.client.state.ids.entries.len());
    try pair.pass(.literal("2s"));
    try pair.client.move(pair.now, &.{ .number = 1 }, .asked);
    // A round trip for the challenge and its answer, and one way for the packet the server follows.
    try pair.pass(.literal("70ms"));
    try expect.equal(@as(u8, 1), pair.client.socketInUse());
    try std.testing.expect(pair.server.peerAddress().eql(&mobile));
    var match: Match = .{};
    try match.play(&pair, 60);
    try std.testing.expect(match.came.get(.server) >= 58 and match.came.get(.client) >= 58);
    // The ids of the old way are given up once nothing of it can come any more, and replaced a round trip later.
    try match.play(&pair, 300);
    for (std.enums.values(Role)) |role| try expect.equal(@as(usize, PeerIds.max_ids), pair.end(role).state.ids.entries.len());
}

test "a client whose socket goes dead in a match has another in use in a third of a second, both ways" {
    var pair: Pair = undefined;
    var match = try begin(&pair, true);
    defer pair.deinit();
    pair.way = .{ .number = 1 };
    match.pause = .initFill(time.zero);
    pair.is_dead[0] = true;
    try match.play(&pair, 120);
    try expect.equal(@as(u8, 1), pair.client.socketInUse());
    // The round trip is 40 ms and an ACK may be held for 25: three probe timeouts are some 200 ms. Then the way is tried,
    // which is a round trip, the server hears of it, and the client hears the server: two more ways.
    for (std.enums.values(Role)) |role| {
        try expectShorter(match.pause.get(role), .literal("400ms"));
        try std.testing.expect(match.pause.get(role).compare(.literal("200ms")) == .gt);
    }
    // It plays on.
    match.came = .initFill(0);
    try match.play(&pair, 60);
    try std.testing.expect(match.came.get(.server) >= 58 and match.came.get(.client) >= 58);
}

test "a client that is told to use a socket that leads nowhere stays, and goes to another after" {
    var pair: Pair = undefined;
    var match = try begin(&pair, false);
    defer pair.deinit();
    pair.is_dead[1] = true;
    try pair.client.move(pair.now, &.{ .number = 1 }, .asked);
    match.came = .initFill(0);
    try match.play(&pair, 250);
    try std.testing.expect(match.came.get(.server) >= 248 and match.came.get(.client) >= 248);
    try std.testing.expect(pair.heard(.client, .stayed) != null);
    try std.testing.expect(pair.client.uses(0) and !pair.client.uses(1));
    try expect.equal(@as(usize, PeerIds.max_ids), pair.client.state.ids.entries.len());
    try pair.client.move(pair.now, &.{ .number = 2 }, .asked);
    try match.play(&pair, 60);
    try std.testing.expect(pair.server.peerAddress().eql(&cable));
}

test "a silence that was only a bad moment moves nobody" {
    var pair: Pair = undefined;
    var match = try begin(&pair, true);
    defer pair.deinit();
    pair.way = .{ .number = 1 };
    pair.is_dead = .{ true, true, false, false };
    while (!pair.client.uses(1)) try match.play(&pair, 1);
    pair.is_dead[0] = false;
    try match.play(&pair, 250);
    try std.testing.expect(pair.client.uses(0) and !pair.client.uses(1));
    try std.testing.expect(pair.server.peerAddress().eql(&home));
    // Nobody asked for it, so nobody is told that it came to nothing.
    try std.testing.expect(pair.heard(.client, .stayed) == null);
}

test "a client without any network goes on trying with the same id, and is back two seconds after there is one" {
    var pair: Pair = undefined;
    var match = try begin(&pair, true);
    defer pair.deinit();
    pair.way = .{ .number = 1 };
    pair.is_dead = @splat(true);
    while (!pair.client.uses(1)) try match.play(&pair, 1);
    const tried = pair.client.state.tried.?.peer_id;
    try match.play(&pair, 600);
    try expect.equal(tried, pair.client.state.tried.?.peer_id);
    try std.testing.expect(pair.client.state.lifetime.isAlive());
    pair.is_dead[1] = false;
    match.came = .initFill(0);
    try match.play(&pair, 125);
    try expect.equal(@as(u8, 1), pair.client.socketInUse());
    try std.testing.expect(match.came.get(.server) > 0 and match.came.get(.client) > 0);
}

test "a client with no other socket is asked for one each second, and goes on" {
    var pair: Pair = undefined;
    var match = try begin(&pair, true);
    defer pair.deinit();
    pair.is_dead[0] = true;
    try match.play(&pair, 120);
    try std.testing.expect(!pair.client.uses(1));
    // It has one from here on.
    pair.way = .{ .number = 2 };
    try match.play(&pair, 90);
    try expect.equal(@as(u8, 2), pair.client.socketInUse());
}

test "a download comes whole though the client goes over in the middle of it, to a way with larger packets and marks" {
    var client = Pair.settings(1);
    client.streams.window = 256 * 1024;
    client.streams.max_window = 256 * 1024;
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true, .client = client, .weather = .{ .rate = 2_000_000, .lost = 1 } });
    defer pair.deinit();
    pair.others[0] = mobile;
    try pair.handshake();
    try pair.pass(.literal("200ms"));
    const size = 2_000_000;
    const id = try pair.server.open(.unidirectional);
    const zeros: [16 * 1024]u8 = @splat(0);
    var sent: usize = 0;
    var got: usize = 0;
    var has_moved = false;
    while (got < size) {
        if (sent < size) sent += try pair.server.write(id, zeros[0..@min(zeros.len, size - sent)]);
        if (got > size / 3 and !has_moved) {
            has_moved = true;
            try pair.client.move(pair.now, &.{ .number = 1, .packet_ceiling = 1472, .marks = true }, .asked);
        }
        try pair.step();
        var chunk: [16 * 1024]u8 = undefined;
        while (pair.client.read(id, &chunk)) |read| {
            if (read != .data) break;
            got += read.data;
        } else |err| try expect.equal(error.UnknownStream, err);
    }
    try std.testing.expect(pair.server.peerAddress().eql(&mobile));
    // It asks with every packet from here on, so that the larger ones are tried.
    pair.weather.lost = 0;
    var match: Match = .{};
    try match.play(&pair, 300);
    try expect.equal(@as(usize, 1472), pair.client.sending().packet);
    try expect.equal(.capable, pair.client.sending().marks);
    try pair.client.move(pair.now, &.{ .number = 0 }, .asked);
    try match.play(&pair, 300);
    try expect.equal(@as(u8, 0), pair.client.socketInUse());
    try expect.equal(@as(usize, 1200), pair.client.sending().packet);
    try expect.equal(.off, pair.client.sending().marks);
}

test "nobody moves who may not" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    const way: Connection.Way = .{ .number = 1 };
    try std.testing.expectError(error.NotConfirmed, pair.client.move(pair.now, &way, .asked));
    try pair.handshake();
    // The server gave no other id.
    try std.testing.expectError(error.NoConnectionId, pair.client.move(pair.now, &way, .asked));
    try std.testing.expectError(error.NotClient, pair.server.move(pair.now, &way, .asked));
    pair.client.close(pair.now, 0, "");
    try std.testing.expectError(error.ConnectionClosed, pair.client.move(pair.now, &way, .asked));
}

test "a client that moves faster than the server gives it ids is told so, and its match goes on" {
    var pair: Pair = undefined;
    var match = try begin(&pair, false);
    defer pair.deinit();
    match.came = .initFill(0);
    var refused: usize = 0;
    for (0..60) |turn| {
        const number: u8 = if (turn % 2 == 0) 1 else 2;
        if (number != pair.client.socketInUse()) pair.client.move(pair.now, &.{ .number = number }, .asked) catch |err| {
            try expect.equal(error.NoConnectionId, err);
            refused += 1;
        };
        try match.play(&pair, 1);
    }
    try std.testing.expect(refused > 0);
    try match.play(&pair, 200);
    try std.testing.expect(match.came.get(.server) >= 250 and match.came.get(.client) >= 250);
    // Each has its ids again, and the client can go where it wants.
    for (std.enums.values(Role)) |role| {
        try std.testing.expect(pair.end(role).state.lifetime.isAlive());
        try expect.equal(@as(usize, PeerIds.max_ids), pair.end(role).state.ids.entries.len());
    }
    const number: u8 = if (pair.client.socketInUse() == 1) 2 else 1;
    try pair.client.move(pair.now, &.{ .number = number }, .asked);
    try match.play(&pair, 60);
    try expect.equal(number, pair.client.socketInUse());
}

test "a server that asks its clients to stay has them stay, and follows one whose router gave it another port" {
    var server = Pair.settings(2);
    server.pins_peer = true;
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true, .server = server });
    defer pair.deinit();
    try pair.handshake();
    var match: Match = .{};
    try match.play(&pair, 60);
    try std.testing.expectError(error.MigrationDisabled, pair.client.move(pair.now, &.{ .number = 1 }, .asked));
    var next = home;
    next.setPort(50_001);
    pair.addresses.set(.client, next);
    match.came = .initFill(0);
    try match.play(&pair, 60);
    try std.testing.expect(pair.server.peerAddress().eql(&next));
    try std.testing.expect(match.came.get(.server) >= 56);
}
