//! A client whose address changes while it is connected, and strangers who would have it seem so.
const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Connection = @import("Connection.zig");
const Cubic = @import("Cubic.zig");
const Pair = @import("../testing/Pair.zig");
const Path = @import("Path.zig");
const PeerIds = @import("PeerIds.zig");
const State = @import("State.zig");
const IpAddress = std.Io.net.IpAddress;
const Role = wire.Role;

const home = Pair.homes.get(.client);
const elsewhere: IpAddress = .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 61_000 } };
const payload: [100]u8 = @splat(7);

/// Plays so many ticks at 60 Hz: both ends send a datagram in each. Returns how many came to each end.
fn play(pair: *Pair, ticks: usize) !std.enums.EnumArray(Role, usize) {
    var came: std.enums.EnumArray(Role, usize) = .initFill(0);
    for (0..ticks) |_| {
        for (std.enums.values(Role)) |role| try pair.end(role).sendDatagram(pair.now, &payload, .{});
        try pair.pass(.literal("16ms"));
        for (std.enums.values(Role)) |role| {
            while (pair.end(role).readDatagram() != null) came.getPtr(role).* += 1;
        }
    }
    return came;
}

fn expectAt(pair: *const Pair, address: *const IpAddress) !void {
    try std.testing.expect(pair.server.peerAddress().eql(address));
}

/// Has the client send a datagram, which reaches the server from `stranger` first. Its own comes too where `is_whole`.
fn copy(pair: *Pair, stranger: *const IpAddress, is_whole: bool) !void {
    try pair.client.sendDatagram(pair.now, &payload, .{});
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    const outgoing = pair.client.send(pair.now, &buffer).?;
    var copied: [Connection.max_datagram_size]u8 = undefined;
    @memcpy(copied[0..outgoing.bytes.len], outgoing.bytes);
    pair.server.receive(pair.now, 0, stranger, .none, copied[0..outgoing.bytes.len]);
    if (is_whole) pair.server.receive(pair.now, 0, &home, .none, outgoing.bytes);
}

test "a client whose port changes in the middle of a game goes on, with what is known of the way" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 60);
    const measured_since = pair.server.state.recovery.rtt.since;
    var next = home;
    next.setPort(50_001);
    pair.addresses.set(.client, next);
    const came = try play(&pair, 60);
    try expectAt(&pair, &next);
    try std.testing.expect(pair.server.state.path.is_validated and pair.server.state.path.check == null);
    try expect.equal(measured_since, pair.server.state.recovery.rtt.since);
    // What the server sent in the two ways of 20 ms before it knew went to the old port: three ticks' or four.
    try std.testing.expect(came.get(.server) >= 56);
    try std.testing.expect(came.get(.client) >= 50);
}

test "a client at another address is sent three times what came from there until it is proven, and then the way is measured anew" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 60);
    // As after a long download.
    pair.server.state.recovery.congestion.window = 1 << 20;
    // Under way to the address the client leaves, and lost there.
    for (0..5) |_| try pair.server.sendDatagram(pair.now, &@as([1000]u8, @splat(1)), .{});
    try pair.pump();
    pair.addresses.set(.client, elsewhere);
    const since = pair.now;
    try pair.client.sendDatagram(pair.now, &payload, .{});
    while (!pair.server.peerAddress().eql(&elsewhere)) try pair.step();
    const state = &pair.server.state;
    // More than may go before it is proven.
    for (0..20) |_| try pair.server.sendDatagram(pair.now, &payload, .{});
    var before: u64 = 0;
    while (!state.path.is_validated) {
        try std.testing.expect(state.path.sent <= 3 * state.path.received);
        before = pair.bytes.get(.server);
        try pair.step();
    }
    // Nothing of the old way holds from here on (RFC 9000 §9.4). What waited went as soon as the address was proven, and that
    // alone takes room in the new window.
    try std.testing.expect(state.recovery.rtt.since == null);
    try std.testing.expect(state.recovery.in_flight > 0);
    try std.testing.expect(state.recovery.in_flight <= pair.bytes.get(.server) - before);
    try expect.equal(Cubic.init(State.least_packet).window, state.recovery.congestion.window);
    // There, the challenge back, and its answer.
    try std.testing.expect(time.between(since, pair.now).compare(.literal("61ms")) == .lt);
    const came = try play(&pair, 60);
    try std.testing.expect(came.get(.server) >= 56 and came.get(.client) >= 56);
    // A full challenge was answered too.
    try std.testing.expect(state.path.check == null and state.kept == null);
    try expectAt(&pair, &elsewhere);
}

/// The bytes on their way to the client.
fn underWay(pair: *const Pair) u64 {
    var bytes: u64 = 0;
    for (pair.flights.items) |flight| {
        if (flight.to == .client) bytes += flight.bytes.len;
    }
    return bytes;
}

test "a client that sends from two machines by turns is proven at both, asked seldom, and has one window" {
    var pair: Pair = undefined;
    // A line that carries so much and no more, with room for all that waits before it: on one without an end the window
    // would double up to the stream's, and nothing be told of it.
    var client = Pair.settings(1);
    client.streams.window = 256 * 1024;
    client.streams.max_window = 256 * 1024;
    try pair.init(.{ .weather = .{ .rate = 1_000_000, .row = .literal("10s") }, .client = client });
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 60);
    const state = &pair.server.state;
    const id = try pair.server.open(.unidirectional);
    const zeros: [32 * 1024]u8 = @splat(0);
    var asked: [2]?time.Instant = @splat(null);
    for (0..300) |tick| {
        pair.second = if (tick % 2 == 0) home else elsewhere;
        pair.addresses.set(.client, if (tick % 2 == 0) elsewhere else home);
        try pair.client.sendDatagram(pair.now, payload[0..40], .{});
        const until = pair.now.saturatingAdd(.literal("16ms"));
        while (pair.now.compare(until) == .lt) {
            _ = try pair.server.write(id, &zeros);
            try pair.step();
            var chunk: [4096]u8 = undefined;
            while (pair.client.read(id, &chunk)) |read| {
                if (read != .data) break;
            } else |err| try expect.equal(error.UnknownStream, err);
            // Not more often than a probe timeout, at either.
            for ([_]*const IpAddress{ &home, &elsewhere }, &asked) |address, *last| {
                const at = (state.pathAt(address, 0) orelse continue).asked_at orelse continue;
                if (last.*) |before| if (!before.eql(at)) try std.testing.expect(time.between(before, at).compare(.literal("40ms")) == .gt);
                last.* = at;
            }
            // The window began anew once, when the second address was proven. Challenges and ACKs may go besides.
            if (tick > 60) try std.testing.expect(underWay(&pair) <= state.recovery.congestion.window + 4 * State.least_packet);
        }
    }
    for ([_]*const IpAddress{ &home, &elsewhere }) |address| {
        const path = state.pathAt(address, 0) orelse return error.Forgotten;
        try std.testing.expect(path.is_validated and path.is_measured);
    }
    // The one it left is forgotten.
    try pair.pass(.literal("5s"));
    try std.testing.expect(state.tried == null and state.kept == null);
    // Nothing is asked or sent any more.
    const sent = pair.datagrams;
    try pair.pass(.literal("2s"));
    try expect.equalDeep(sent.values, pair.datagrams.values);
}

test "a client whose new network is dark for half a second is proven as soon as it is not" {
    var pair: Pair = undefined;
    // Less than the time between two challenges.
    try pair.init(.{ .weather = .{ .delay = .literal("5ms") } });
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 60);
    pair.addresses.set(.client, elsewhere);
    try pair.client.sendDatagram(pair.now, &payload, .{});
    while (!pair.server.peerAddress().eql(&elsewhere)) try pair.step();
    pair.is_cut = true;
    try pair.pass(.literal("500ms"));
    try std.testing.expect(!pair.server.state.path.is_validated);
    pair.is_cut = false;
    try pair.pass(.literal("400ms"));
    try expectAt(&pair, &elsewhere);
    try std.testing.expect(pair.server.state.path.is_validated);
}

test "a stream comes whole though the address changes in the middle of it" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    const size = 200_000;
    const id = try pair.server.open(.unidirectional);
    const zeros: [4096]u8 = @splat(0);
    var sent: usize = 0;
    var got: usize = 0;
    while (got < size) {
        if (sent < size) sent += try pair.server.write(id, zeros[0..@min(zeros.len, size - sent)]);
        if (got > size / 2 and pair.addresses.getPtrConst(.client).eql(&home)) {
            pair.addresses.set(.client, elsewhere);
            pair.client.ping();
        }
        try pair.step();
        var chunk: [4096]u8 = undefined;
        const read = pair.client.read(id, &chunk) catch |err| switch (err) {
            // Its first frame has not come.
            error.UnknownStream => continue,
            else => |other| return other,
        };
        if (read == .data) got += read.data;
    }
    try expectAt(&pair, &elsewhere);
}

test "whoever sends copies of a client's packets ahead of them does not carry the connection off" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    try pair.pass(.literal("1s"));
    try copy(&pair, &elsewhere, false);
    try expectAt(&pair, &elsewhere);
    // The client's own packet was lost. It answers the challenge at the address it has, and that brings the server back.
    const since = pair.now;
    while (!pair.server.peerAddress().eql(&home)) try pair.step();
    try std.testing.expect(time.between(since, pair.now).compare(.literal("41ms")) == .lt);

    // Its own comes behind the copy: the server is back at once, and follows no other copy.
    try pair.pass(.literal("1s"));
    try copy(&pair, &elsewhere, true);
    try expectAt(&pair, &home);
    for (0..10) |_| {
        try copy(&pair, &elsewhere, false);
        try expectAt(&pair, &home);
    }
    const came = try play(&pair, 300);
    try std.testing.expect(came.get(.server) >= 296 and came.get(.client) >= 296);
    // Later the client may go there itself.
    pair.addresses.set(.client, elsewhere);
    _ = try play(&pair, 60);
    try expectAt(&pair, &elsewhere);
    try std.testing.expect(pair.server.state.path.is_validated);
}

test "a copy from the address a client left holds the server there no longer than that takes to answer" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 60);
    pair.addresses.set(.client, elsewhere);
    try copy(&pair, &elsewhere, true);
    // Nothing says yet which of the two is the copy.
    try expectAt(&pair, &home);
    var ticks: usize = 0;
    while (!pair.server.peerAddress().eql(&elsewhere)) : (ticks += 1) {
        // Two probe timeouts. Nobody is followed to where a copy came from for three seconds, which are 187 ticks.
        if (ticks == 20) return error.HeldTooLong;
        _ = try play(&pair, 1);
    }
    try std.testing.expect(pair.server.state.path.is_validated);
    // No other copy from there does anything.
    for (0..10) |_| {
        try copy(&pair, &elsewhere, true);
        try expectAt(&pair, &elsewhere);
    }
    const came = try play(&pair, 60);
    try std.testing.expect(came.get(.server) >= 56 and came.get(.client) >= 56);
    try expectAt(&pair, &elsewhere);
}

test "a client that answers where it was is not left for somebody who sends all on, both ways" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 60);
    pair.second = elsewhere;
    for (0..60) |_| {
        // The copy is there first each time.
        try copy(&pair, &elsewhere, true);
        try expectAt(&pair, &home);
        _ = try play(&pair, 1);
        try expectAt(&pair, &home);
    }
    // The other address was proven too, by the client's own answer.
    try std.testing.expect(pair.server.state.tried.?.isAt(&elsewhere, 0) and pair.server.state.tried.?.is_validated);
}

test "a client that is not where it seemed to be is sent to where it was" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 60);
    const measured_since = pair.server.state.recovery.rtt.since;
    try copy(&pair, &elsewhere, false);
    // No answer comes from either address.
    pair.is_cut = true;
    try pair.server.sendDatagram(pair.now, &payload, .{});
    try pair.pass(.literal("2500ms"));
    try expectAt(&pair, &elsewhere);
    try std.testing.expect(pair.server.state.path.sent <= 3 * pair.server.state.path.received);
    // Three times the wait for a way nothing is known of: 333 ms and four times its half.
    try pair.pass(.literal("600ms"));
    try expectAt(&pair, &home);
    try std.testing.expect(pair.server.state.path.is_validated);
    try expect.equal(measured_since, pair.server.state.recovery.rtt.since);
    pair.is_cut = false;
    const came = try play(&pair, 60);
    try std.testing.expect(came.get(.server) >= 56 and came.get(.client) >= 56);
}

test "a datagram too large for an address that is not proven does not hold up a small one behind it" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 60);
    pair.addresses.set(.client, elsewhere);
    try pair.client.sendDatagram(pair.now, payload[0..60], .{});
    while (!pair.server.peerAddress().eql(&elsewhere)) try pair.step();
    // Nothing more comes from there, and no answer to the challenge.
    pair.is_cut = true;
    const state = &pair.server.state;
    try pair.server.sendDatagram(pair.now, &@as([600]u8, @splat(1)), .{});
    try pair.server.sendDatagram(pair.now, payload[0..80], .{});
    try std.testing.expect(state.path.budget() < 600);
    try pair.pump();
    try expect.equal(@as(u64, 600), state.datagrams.waiting_bytes);
    try std.testing.expect(state.path.sent <= 3 * state.path.received);
}

test "a close at an address that is not proven leaves its words out where they do not fit, and says its code" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 60);
    pair.addresses.set(.client, elsewhere);
    try pair.client.sendDatagram(pair.now, payload[0..60], .{});
    while (!pair.server.peerAddress().eql(&elsewhere)) try pair.step();
    const path = &pair.server.state.path;
    try std.testing.expect(!path.is_validated);
    // Too little for any datagram: it stays due.
    path.sent = path.received * 3 - 90;
    pair.server.close(pair.now, 9, &@as([128]u8, @splat('w')));
    try pair.pump();
    try std.testing.expect(pair.server.state.lifetime.is_farewell_due);
    // Enough for the code alone.
    path.sent -= 20;
    try pair.pump();
    try std.testing.expect(!pair.server.state.lifetime.is_farewell_due);
    const told = try pair.wait(.client, .closed);
    try expect.equal(@as(u62, 9), told.closed.peer.application);
    try expect.equalSlices(u8, "", pair.client.closeReason());
}

test "an end that closes at an address that is not proven keeps to what the address may have, and to three times what comes" {
    // Whether the address has had all it may when the end closes, so that the first closing frame waits too.
    for ([_]bool{ false, true }) |is_spent| {
        var pair: Pair = undefined;
        try pair.init(.{});
        defer pair.deinit();
        try pair.handshake();
        _ = try play(&pair, 60);
        pair.addresses.set(.client, elsewhere);
        try pair.client.sendDatagram(pair.now, payload[0..60], .{});
        while (!pair.server.peerAddress().eql(&elsewhere)) try pair.step();
        const path = &pair.server.state.path;
        try std.testing.expect(!path.is_validated);
        path.sent = if (is_spent) path.received * 3 else 0;
        pair.server.close(pair.now, 9, &@as([128]u8, @splat('w')));
        var buffer: [Connection.max_datagram_size]u8 = undefined;
        // It answers nobody, and goes where the address may have it.
        try expect.equal(is_spent, pair.server.send(pair.now, &buffer) == null);
        var came: usize = 0;
        var went: usize = 0;
        for (0..200) |_| {
            var small: [21]u8 = @splat(0x41);
            came += small.len;
            pair.bring(.server, &small);
            while (pair.server.send(pair.now, &buffer)) |answer| went += answer.bytes.len;
            try std.testing.expect(path.sent <= 3 * path.received);
            try std.testing.expect(went <= 3 * came);
        }
        try std.testing.expect(!path.is_validated and went > 0);
    }
}

test "a client goes to an address of the family it uses already, and to none that is no address" {
    const ip4: std.Io.net.Ip4Address = .{ .bytes = .{ 192, 0, 2, 9 }, .port = 5001 };
    const ip6: std.Io.net.Ip6Address = .{ .bytes = @as([15]u8, @splat(0x20)) ++ [1]u8{9}, .port = 5001 };
    const mapped: std.Io.net.Ip6Address = .{ .bytes = @as([10]u8, @splat(0)) ++ [6]u8{ 0xff, 0xff, 192, 0, 2, 9 }, .port = 5001 };
    const both = preferring(ip4, ip6);
    const by_ip4 = Pair.homes.get(.server);
    const by_ip6: IpAddress = .{ .ip6 = .{ .bytes = @splat(0x20), .port = 4433 } };
    // A socket of IPv6 that reached a server of IPv4 reaches another one so.
    const by_mapped: IpAddress = .{ .ip6 = .{ .bytes = @as([10]u8, @splat(0)) ++ [6]u8{ 0xff, 0xff, 192, 0, 2, 2 }, .port = 4433 } };
    try std.testing.expect(Path.preferredFrom(&by_ip4, &both).?.eql(&.{ .ip4 = ip4 }));
    try std.testing.expect(Path.preferredFrom(&by_ip6, &both).?.eql(&.{ .ip6 = ip6 }));
    try std.testing.expect(Path.preferredFrom(&by_mapped, &both).?.eql(&.{ .ip6 = mapped }));
    try std.testing.expect(Path.preferredFrom(&by_ip4, &preferring(null, ip6)) == null);
    try std.testing.expect(Path.preferredFrom(&by_mapped, &preferring(null, ip6)) == null);
    try std.testing.expect(Path.preferredFrom(&by_ip6, &preferring(ip4, null)) == null);
    try std.testing.expect(Path.preferredFrom(&by_ip6, &preferring(null, mapped)) == null);
    // Port 0, no machine, and where it is already.
    try std.testing.expect(Path.preferredFrom(&by_ip4, &preferring(.{ .bytes = ip4.bytes, .port = 0 }, null)) == null);
    try std.testing.expect(Path.preferredFrom(&by_ip4, &preferring(.{ .bytes = @splat(0), .port = 5001 }, null)) == null);
    try std.testing.expect(Path.preferredFrom(&.{ .ip4 = ip4 }, &both) == null);
}

fn preferring(ip4: ?std.Io.net.Ip4Address, ip6: ?std.Io.net.Ip6Address) wire.Parameters.PreferredAddress {
    return .{ .ip4 = ip4, .ip6 = ip6, .connection_id = Pair.id("the desk"), .reset_token = Pair.reset_token };
}

test "a challenge is answered where it came from, and moves nobody" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    try pair.pass(.literal("1s"));
    pair.addresses.set(.client, elsewhere);
    // The rest is padding.
    var probe: [200]u8 = @splat(0);
    var w: std.Io.Writer = .fixed(&probe);
    try (wire.Frame{ .path_challenge = @splat(3) }).write(&w);
    try pair.forge(.client, .application, &probe);
    try expectAt(&pair, &home);
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    const answer = pair.server.send(pair.now, &buffer).?;
    try std.testing.expect(answer.to.eql(&elsewhere));
    // 200 bytes came besides the header and the tag.
    try std.testing.expect(answer.bytes.len <= 3 * (200 + 40));
    try expectAt(&pair, &home);
}

test "a client looks at nothing that does not come from its server" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    try pair.pass(.literal("1s"));
    try pair.server.sendDatagram(pair.now, &payload, .{});
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    const outgoing = pair.server.send(pair.now, &buffer).?;
    pair.client.receive(pair.now, 0, &elsewhere, .none, outgoing.bytes);
    try std.testing.expect(pair.client.readDatagram() == null);
    try std.testing.expect(pair.client.peerAddress().eql(Pair.homes.getPtrConst(.server)));
}

test "each end has four ids of the other's, though packets with them are lost" {
    for (0..20) |seed| {
        var pair: Pair = undefined;
        try pair.init(.{ .gives_ids = true, .seed = seed, .weather = .{ .lost = 20 } });
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("8s"));
        for (std.enums.values(Role)) |role| {
            try expect.equal(@as(usize, PeerIds.max_ids), pair.end(role).state.ids.entries.len());
            try expect.equal(@as(u64, PeerIds.max_ids - 1), pair.given.get(role));
        }
    }
}

/// Has the client send to another of the server's ids from here on, as when it goes elsewhere.
fn changeId(pair: *Pair) !void {
    const state = &pair.client.state;
    const last = state.path.peer_id.?;
    state.path.peer_id = state.ids.take() orelse return error.NoOther;
    try state.ids.giveUp(last);
}

test "an id that is given up while packets are on their way to it costs none of them, and has another in its place" {
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true });
    defer pair.deinit();
    try pair.handshake();
    var came = (try play(&pair, 10)).get(.server);
    for (0..5) |i| {
        // On its way to the id that is given up by the next.
        try pair.client.sendDatagram(pair.now, &payload, .{});
        try pair.pump();
        try changeId(&pair);
        came += (try play(&pair, 15)).get(.server);
        try expect.equal(@as(u64, 4 + i), pair.given.get(.server));
        try expect.equal(@as(usize, PeerIds.max_ids), pair.client.state.ids.entries.len());
    }
    // Long after nothing goes to them any more.
    try pair.pass(.literal("1s"));
    came += (try play(&pair, 1)).get(.server);
    try expect.equal(@as(usize, 10 + 5 * 16), came);
    try expect.equal(@as(u64, 5), pair.gone.get(.server));
    try expect.equal(@as(f64, 0), pair.client.sending().loss);
    try std.testing.expect(pair.server.unreadable() == 0 and pair.server.state.lifetime.isAlive());
}

test "a server takes back the id its client uses, and the client goes on with another" {
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true });
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 10);
    const second = pair.server.state.local_ids.entries.constItems()[1];
    // The frame of number 1 again, and now it says that 0 is over.
    try pair.say(.server, &.{.{ .new_connection_id = .{ .sequence = 1, .retire_prior_to = 1, .connection_id = second.id, .reset_token = second.token.? } }});
    try std.testing.expect(pair.client.peerId().eql(&second.id));
    const came = try play(&pair, 60);
    try std.testing.expect(came.get(.server) >= 57 and came.get(.client) >= 57);
    try expect.equal(@as(usize, PeerIds.max_ids), pair.client.state.ids.entries.len());
}

test "behind a router that gives another port, and for a stranger's copies, no id is used up" {
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true });
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 20);
    var next = home;
    for (1..8) |i| {
        next.setPort(@intCast(50_000 + i)); // safe: below 50,008
        pair.addresses.set(.client, next);
        _ = try play(&pair, 20);
        try expectAt(&pair, &next);
    }
    var stranger = elsewhere;
    for (0..20) |i| {
        stranger.ip4.bytes[3] = @intCast(i); // safe: below 20
        try pair.client.sendDatagram(pair.now, &payload, .{});
        var buffer: [Connection.max_datagram_size]u8 = undefined;
        pair.server.receive(pair.now, 0, &stranger, .none, pair.client.send(pair.now, &buffer).?.bytes);
        _ = try play(&pair, 5);
    }
    // The client goes on with one id, and is sent to by one (RFC 9000 §9.5).
    try expect.equal(@as(?PeerIds.Number, .first), pair.server.state.path.peer_id);
    try expect.equal(@as(u64, PeerIds.max_ids - 1), pair.given.get(.client));
    try std.testing.expect(pair.server.state.lifetime.isAlive());
}

test "a client that comes from elsewhere to another id is sent to by another of its own, and by none where it gave no more" {
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true });
    defer pair.deinit();
    try pair.handshake();
    _ = try play(&pair, 20);
    const state = &pair.server.state;
    try changeId(&pair);
    pair.addresses.set(.client, elsewhere);
    _ = try play(&pair, 60);
    try expectAt(&pair, &elsewhere);
    const second = state.path.peer_id.?;
    try std.testing.expect(second != .first);
    // The one of the address it left is given up with it, and the client gives another.
    try pair.pass(.literal("5s"));
    _ = try play(&pair, 3);
    try std.testing.expect(!state.ids.has(.first));
    try expect.equal(@as(u64, PeerIds.max_ids), pair.given.get(.client));

    // Every other is on some path.
    while (state.ids.take() != null) {}
    try changeId(&pair);
    pair.addresses.set(.client, home);
    const before = pair.datagrams.get(.server);
    try pair.client.sendDatagram(pair.now, &payload, .{});
    try pair.pass(.literal("500ms"));
    try expectAt(&pair, &elsewhere);
    try std.testing.expect(state.pathAt(&home, 0).?.sent == 0);
    try std.testing.expect(pair.datagrams.get(.server) > before);
    // With one more it follows.
    try state.ids.giveUp(state.ids.entries.constItems()[3].sequence);
    pair.second = elsewhere;
    _ = try play(&pair, 60);
    try expectAt(&pair, &home);
}
