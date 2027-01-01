//! The version of a connection (RFC 9368, RFC 9369): how both ends come to one, and what is good for that one alone.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Connection = @import("Connection.zig");
const Ending = @import("Lifetime.zig").Ending;
const options_of = @import("Options.zig");
const Pair = @import("../testing/Pair.zig");
const SessionCache = cloak.tls.SessionCache;
const TicketKeys = cloak.tls.TicketKeys;
const ReplayGuard = cloak.tls.quic.ReplayGuard;
const Spoken = wire.SpokenVersion;

const gpa = std.testing.allocator;

/// A version no package speaks, and one that is kept to be unknown.
const unknown: wire.Version = @fromBackingInt(@as(u32, 0x0102_0304));
const reserved: wire.Version = @fromBackingInt(@as(u32, 0x1a2a_3a4a));

/// The calendar's time so many seconds after the tests' own.
fn at(seconds: i64) std.Io.Timestamp {
    return Pair.wall.toTimestamp().addDuration(.fromSeconds(seconds));
}

/// Settings of an end that speaks these, the first best.
fn speaking(seed: u8, versions: []const Spoken) !options_of.Settings {
    var settings = Pair.settings(seed);
    settings.versions = try .init(versions);
    return settings;
}

/// Two ends that speak these.
fn between(client: []const Spoken, server: []const Spoken) !Pair.Setup {
    return .{ .client = try speaking(1, client), .server = try speaking(2, server) };
}

/// Has the client ask something, and the server read it.
fn ask(pair: *Pair) !void {
    const id = try pair.client.open(.bidirectional);
    try expect.equal(@as(usize, 3), try pair.client.writeParts(id, &.{"ask"}, .end));
    try expect.equal(id, (try pair.wait(.server, .opened)).opened);
    var got: [8]u8 = undefined;
    var many: usize = 0;
    while (true) switch (try pair.server.read(id, got[many..])) {
        .data => |count| many += count,
        .end => break,
        .empty => try pair.step(),
        .reset => return error.WasReset,
    };
    try expect.equalSlices(u8, "ask", got[0..many]);
}

fn expectVersion(pair: *Pair, version: Spoken) !void {
    try expect.equal(version, pair.client.version());
    try expect.equal(version, pair.server.version());
}

/// The parameter `version_information` among these bytes, from its number on. It names `chosen`.
fn information(bytes: []u8, chosen: Spoken, comptime available: usize) ![]u8 {
    const len = 4 * (1 + available);
    var head = [_]u8{ 0x11, len, 0, 0, 0, 0 };
    std.mem.writeInt(u32, head[2..], @backingInt(chosen.number()), .big);
    const begin = std.mem.find(u8, bytes, &head) orelse return error.NoVersionInformation;
    return bytes[begin..][0 .. 2 + len];
}

/// The client's first words, which nobody has sent yet.
fn hello(pair: *Pair) []u8 {
    return pair.client.state.handshaking.levels.getPtr(.initial).out.ring.memory;
}

/// What the server will say of itself.
fn answer(pair: *Pair) []u8 {
    return &pair.server.state.handshaking.encoded;
}

/// A parameter's number that is kept to mean nothing (RFC 9000 §18.1).
const no_parameter = 27;

/// Gives the client a Version Negotiation packet that answers its first one.
fn offer(pair: *Pair, versions: []const wire.Version) !void {
    var buffer: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    const negotiation: wire.invariant.Offer = .{ .destination = Pair.client_id.slice(), .source = Pair.original.slice(), .versions = versions };
    try negotiation.write(&w);
    pair.bring(.client, w.buffered());
}

test "a server takes its client over to the version it likes better, in as many round trips" {
    for ([_][2]Spoken{ .{ .v1, .v2 }, .{ .v2, .v1 } }) |order| {
        var spans: [2]time.Span = undefined;
        for (&spans, [_][]const Spoken{ &order, &.{ order[1], order[0] } }) |*span, server| {
            var pair: Pair = undefined;
            try pair.init(try between(&order, server));
            defer pair.deinit();
            const begun = pair.now;
            try pair.handshake();
            span.* = time.between(begun, pair.now);
            try expectVersion(&pair, server[0]);
            try ask(&pair);
        }
        try expect.equal(spans[0], spans[1]);
    }
}

test "the version changes over a network that loses, doubles and turns around packets" {
    for (1..17) |seed| {
        errdefer std.debug.print("seed {d}\n", .{seed});
        const order: [2]Spoken = if (seed % 2 == 0) .{ .v1, .v2 } else .{ .v2, .v1 };
        var setup = try between(&order, &.{ order[1], order[0] });
        setup.seed = seed;
        setup.weather = .{ .lost = 20, .doubled = 10, .jitter = .literal("15ms") };
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        try expectVersion(&pair, order[1]);
        try ask(&pair);
    }
}

test "a server that has read what its client speaks writes no more in the version the connection began in" {
    var pair: Pair = undefined;
    try pair.init(try between(&.{ .v1, .v2 }, &.{ .v2, .v1 }));
    defer pair.deinit();
    try pair.pump();
    pair.now = pair.nextMoment() orelse return error.NothingHappens;
    // A hello may be of several packets, and those before the last are acknowledged in the client's version: the server
    // has not read what the client speaks (RFC 9369 §4.1).
    while (!pair.server.state.keyring.hasGoneOver()) {
        pair.loseTo(.client);
        try std.testing.expect(try pair.land());
    }
    var many: usize = 0;
    for (pair.flights.items) |flight| {
        if (flight.to != .client) continue;
        var packets: wire.packet.Packets = .init(flight.bytes, .clamp(Pair.client_id.len()));
        while (try packets.next()) |packet| {
            try expect.equal(Spoken.v2, packet.sealed.version orelse continue);
            many += 1;
        }
    }
    try std.testing.expect(many > 1);
}

test "a server stays in its client's version where it likes that best, or has to" {
    const Case = struct { client: []const Spoken, server: []const Spoken, groups: []const cloak.tls.Group = cloak.tls.Group.default };
    for ([_]Case{
        .{ .client = &.{ .v1, .v2 }, .server = &.{ .v1, .v2 } },
        .{ .client = &.{ .v2, .v1 }, .server = &.{ .v2, .v1 } },
        .{ .client = &.{ .v2, .v1 }, .server = &.{.v2} },
        // The client does not say that it speaks the other.
        .{ .client = &.{.v1}, .server = &.{ .v2, .v1 } },
        .{ .client = &.{.v2}, .server = &.{ .v1, .v2 } },
        // To ask for another hello is the server's first word, before it has read what the client speaks.
        .{ .client = &.{ .v1, .v2 }, .server = &.{ .v2, .v1 }, .groups = &.{.p256} },
    }, 0..) |case, number| {
        errdefer std.debug.print("case {d}\n", .{number});
        var setup = try between(case.client, case.server);
        setup.server_groups = case.groups;
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        try expectVersion(&pair, case.client[0]);
        try ask(&pair);
    }
}

test "a peer that says nothing of its versions is stayed with in the one the connection began in" {
    var pair: Pair = undefined;
    try pair.init(try between(&.{ .v1, .v2 }, &.{ .v1, .v2 }));
    defer pair.deinit();
    (try information(answer(&pair), .v1, 2))[0] = no_parameter;
    try pair.handshake();
    try expectVersion(&pair, .v1);

    var other: Pair = undefined;
    try other.init(try between(&.{ .v1, .v2 }, &.{ .v2, .v1 }));
    defer other.deinit();
    // The handshake cannot end, as the client did not send what it thinks it did. The server has decided before that.
    (try information(hello(&other), .v1, 2))[0] = no_parameter;
    while (other.server.state.handshaking.peer == null) try other.step();
    try std.testing.expect(other.server.state.handshaking.peer.?.version_information == null);
    try expect.equal(Spoken.v1, other.server.version());
}

test "a client that chose another version than its packets are in is refused" {
    var pair: Pair = undefined;
    try pair.init(try between(&.{ .v1, .v2 }, &.{ .v1, .v2 }));
    defer pair.deinit();
    const said = try information(hello(&pair), .v1, 2);
    std.mem.writeInt(u32, said[2..6], @backingInt(wire.Version.v2), .big);
    while (pair.server.state.lifetime.isAlive()) try pair.step();
    try pair.expectFault(.server, error.VersionMismatch, .version_negotiation_error);
}

test "a server that chose another version than its packets are in is refused" {
    var pair: Pair = undefined;
    try pair.init(try between(&.{ .v1, .v2 }, &.{ .v1, .v2 }));
    defer pair.deinit();
    const said = try information(answer(&pair), .v1, 2);
    std.mem.writeInt(u32, said[2..6], @backingInt(wire.Version.v2), .big);
    while (pair.client.state.lifetime.isAlive()) try pair.step();
    try pair.expectFault(.client, error.VersionMismatch, .version_negotiation_error);
}

test "a server may choose a version that it does not list" {
    // It may be about to give that version up (RFC 9368 §3).
    var pair: Pair = undefined;
    try pair.init(try between(&.{ .v1, .v2 }, &.{.v1}));
    defer pair.deinit();
    const said = try information(answer(&pair), .v1, 1);
    std.mem.writeInt(u32, said[6..10], @backingInt(wire.Version.v2), .big);
    try pair.handshake();
    try expectVersion(&pair, .v1);
    try ask(&pair);
}

test "a server's list of versions leads to another, to none, or nowhere" {
    const Case = struct { versions: []const wire.Version, ending: ?Ending };
    for ([_]Case{
        .{ .versions = &.{ unknown, reserved, .v2 }, .ending = .{ .other_version = .v2 } },
        .{ .versions = &.{ unknown, reserved }, .ending = .no_common_version },
        // It answers nobody who speaks the version it names (RFC 9000 §6.2).
        .{ .versions = &.{ .v2, .v1 }, .ending = null },
    }) |case| {
        var pair: Pair = undefined;
        try pair.init(try between(&.{ .v1, .v2 }, &.{ .v1, .v2 }));
        defer pair.deinit();
        try pair.pump();
        try offer(&pair, case.versions);
        if (case.ending) |ending| {
            try expect.equal(ending, pair.heard(.client, .closed).?.closed);
            try std.testing.expect(pair.client.isOver());
        } else try pair.handshake();
    }
}

test "a second attempt is in the version the server listed, and takes no other list" {
    for ([_]Spoken{ .v1, .v2 }) |second| {
        const first: Spoken = if (second == .v1) .v2 else .v1;
        var setup = try between(&.{ first, second }, &.{second});
        setup.after_negotiation = second;
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try pair.pump();
        try offer(&pair, &.{first.number()});
        try offer(&pair, &.{unknown});
        try pair.handshake();
        try expectVersion(&pair, second);
        try ask(&pair);
    }
}

test "a client that was led to a lesser version than the server speaks finds it out" {
    // Whether the server stays in it, or goes over to the better one.
    for ([_][]const Spoken{ &.{ .v2, .v1 }, &.{ .v1, .v2 } }) |server| {
        var setup = try between(&.{ .v1, .v2 }, server);
        setup.after_negotiation = .v2;
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        while (pair.client.state.lifetime.isAlive()) try pair.step();
        try pair.expectFault(.client, error.VersionMismatch, .version_negotiation_error);
    }
}

test "after a list of versions the server has to say its own, but for one that speaks version 1 alone" {
    // Another version, and nothing.
    var pair: Pair = undefined;
    var setup = try between(&.{ .v1, .v2 }, &.{.v2});
    setup.after_negotiation = .v2;
    try pair.init(setup);
    defer pair.deinit();
    (try information(answer(&pair), .v2, 1))[0] = no_parameter;
    while (pair.client.state.lifetime.isAlive()) try pair.step();
    try pair.expectFault(.client, error.VersionMismatch, .version_negotiation_error);

    // Version 1, and nothing, after a beginning in another.
    var back: Pair = undefined;
    setup = try between(&.{ .v1, .v2 }, &.{ .v1, .v2 });
    setup.after_negotiation = .v2;
    try back.init(setup);
    defer back.deinit();
    (try information(answer(&back), .v2, 2))[0] = no_parameter;
    while (back.client.state.lifetime.isAlive()) try back.step();
    try back.expectFault(.client, error.VersionMismatch, .version_negotiation_error);

    // Version 1, and nothing (RFC 9368 §8).
    var old: Pair = undefined;
    setup = try between(&.{ .v2, .v1 }, &.{.v1});
    setup.after_negotiation = .v1;
    try old.init(setup);
    defer old.deinit();
    (try information(answer(&old), .v1, 1))[0] = no_parameter;
    try old.handshake();
    try expectVersion(&old, .v1);

    // A list with nothing in it: what was the list is another parameter now.
    var empty: Pair = undefined;
    setup = try between(&.{ .v1, .v2 }, &.{ .v2, .v1 });
    setup.after_negotiation = .v2;
    try empty.init(setup);
    defer empty.deinit();
    const said = try information(answer(&empty), .v2, 2);
    said[1] = 4;
    said[6] = no_parameter;
    said[7] = 6;
    while (empty.client.state.lifetime.isAlive()) try empty.step();
    try empty.expectFault(.client, error.VersionMismatch, .version_negotiation_error);
}

test "a Retry is in the version of the packet it answers, and the version can still change after it" {
    const retry_id = Pair.id("retry id");
    for ([_][2]Spoken{ .{ .v1, .v2 }, .{ .v2, .v1 } }) |order| {
        var setup = try between(&order, &.{ order[1], order[0] });
        setup.retry = retry_id;
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try pair.pump();
        pair.loseAll();
        // First in the other version, which is dropped, though everything in it is right.
        for ([_]Spoken{ order[1], order[0] }) |version| {
            try std.testing.expect(pair.client.state.retry == null);
            var buffer: [128]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buffer);
            const header: wire.packet.RetryHeader = .{ .version = version, .destination = Pair.client_id, .source = retry_id, .token = "come again" };
            try header.write(&w);
            const tag = try cloak.tls.quic.retry.tag(if (version == .v1) .v1 else .v2, Pair.original.slice(), w.buffered());
            try w.writeAll(&tag);
            pair.bring(.client, w.buffered());
        }
        try std.testing.expect(pair.client.state.retry != null);
        try pair.handshake();
        try expectVersion(&pair, order[1]);
        try ask(&pair);
    }
}

test "a packet of a version the connection is not in is none of it" {
    var pair: Pair = undefined;
    try pair.init(try between(&.{ .v1, .v2 }, &.{ .v2, .v1 }));
    defer pair.deinit();
    const client = &pair.client.state;
    // Not known yet: in any this end speaks.
    try expect.equal(true, client.handshaking.admits(&client.keyring, .v1) and client.handshaking.admits(&client.keyring, .v2));
    try pair.handshake();
    for ([_]*Connection{ &pair.client, &pair.server }) |connection| {
        const state = &connection.state;
        try expect.equal(true, state.handshaking.admits(&state.keyring, .v2));
        try expect.equal(false, state.handshaking.admits(&state.keyring, .v1));
    }

    // And never one this end does not speak.
    var narrow: Pair = undefined;
    try narrow.init(try between(&.{.v1}, &.{.v1}));
    defer narrow.deinit();
    const other = &narrow.client.state;
    try expect.equal(false, other.handshaking.admits(&other.keyring, .v2));
}

test "an end is not made for what it cannot do" {
    var pair: Pair = undefined;
    // It speaks nothing.
    var setup = try between(&.{.v1}, &.{.v1});
    setup.client.versions = .{};
    try expect.failure(error.InvalidOptions, pair.init(setup));
    // It is to begin in, or to answer in, what it does not speak.
    setup = try between(&.{.v1}, &.{ .v1, .v2 });
    setup.after_negotiation = .v2;
    try expect.failure(error.InvalidOptions, pair.init(setup));
    try expect.failure(error.InvalidOptions, pair.init(try between(&.{.v2}, &.{.v1})));
    // Tickets of both versions would be opened with the same key.
    var keys: TicketKeys = try .init(gpa, .{});
    defer keys.deinit();
    setup = .{ .tickets = &keys, .tickets_v2 = &keys };
    try expect.failure(error.InvalidOptions, pair.init(setup));
}

/// What both sides keep from one connection to the next.
const Kept = struct {
    cache: SessionCache,
    tickets: TicketKeys,
    tickets_v2: TicketKeys,
    guard: ReplayGuard,

    fn init(kept: *Kept) !void {
        kept.cache = try .init(gpa, .{});
        errdefer kept.cache.deinit();
        kept.tickets = try .init(gpa, .{});
        errdefer kept.tickets.deinit();
        try kept.tickets.rotate(&@as([32]u8, @splat(1)), at(-60));
        kept.tickets_v2 = try .init(gpa, .{});
        errdefer kept.tickets_v2.deinit();
        try kept.tickets_v2.rotate(&@as([32]u8, @splat(2)), at(-60));
        kept.guard = try .init(gpa, .{}, &@as([32]u8, @splat(1)), at(-60));
    }

    fn deinit(kept: *Kept) void {
        kept.guard.deinit();
        kept.tickets_v2.deinit();
        kept.tickets.deinit();
        kept.cache.deinit();
        kept.* = undefined;
    }

    /// `how`, with all that is kept, so many seconds after the tests begin.
    fn setup(kept: *Kept, seconds: i64, how: Pair.Setup) Pair.Setup {
        var made = how;
        made.cache = &kept.cache;
        made.tickets = &kept.tickets;
        made.tickets_v2 = &kept.tickets_v2;
        made.client.wall = at(seconds);
        made.server.wall = at(seconds);
        return made;
    }

    /// Connects, and says whether the session was an earlier one's.
    fn visit(kept: *Kept, seconds: i64, how: Pair.Setup) !bool {
        var pair: Pair = undefined;
        try pair.init(kept.setup(seconds, how));
        defer pair.deinit();
        try pair.handshake();
        // The server's tickets.
        try pair.pass(.literal("3s"));
        const resumed = pair.client.info().?.resumed;
        try expect.equal(resumed, pair.server.info().?.resumed);
        return resumed;
    }
};

test "a session is gone on with in the version it came in, and in no other" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    const old = try between(&.{.v1}, &.{ .v1, .v2 });
    const new = try between(&.{.v2}, &.{ .v1, .v2 });
    try expect.equal(false, try kept.visit(0, old));
    try expect.equal(@as(usize, 2), kept.cache.count());
    try expect.equal(false, try kept.visit(60, new));
    try expect.equal(@as(usize, 4), kept.cache.count());
    try expect.equal(true, try kept.visit(120, new));
    try expect.equal(true, try kept.visit(180, old));
}

test "a server that has no keys for tickets of version 2 gives none there" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    for (0..2) |times| {
        var setup = kept.setup(@intCast(60 * times), try between(&.{.v2}, &.{.v2})); // safe: 60 at most
        setup.tickets_v2 = null;
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("3s"));
        try expect.equal(false, pair.client.info().?.resumed);
        try expect.equal(@as(usize, 0), kept.cache.count());
    }
}

test "a connection whose version changed leaves no session, and goes on with one of the version it began in" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    const over = try between(&.{ .v1, .v2 }, &.{ .v2, .v1 });
    try expect.equal(false, try kept.visit(0, over));
    try expect.equal(@as(usize, 0), kept.cache.count());
    try expect.equal(false, try kept.visit(60, try between(&.{.v1}, &.{.v1})));
    try expect.equal(@as(usize, 2), kept.cache.count());
    try expect.equal(true, try kept.visit(120, over));
    try expect.equal(@as(usize, 1), kept.cache.count());
}

test "early data stays in the version the client began in, and is taken by a server that goes over to the other" {
    for ([_][2]Spoken{ .{ .v1, .v2 }, .{ .v2, .v1 } }) |order| {
        var kept: Kept = undefined;
        try kept.init();
        defer kept.deinit();
        const early: options_of.EarlyData = .{ .guard = &kept.guard, .takes_unproven = true };
        var before = try between(order[0..1], order[0..1]);
        before.is_early = true;
        before.early = early;
        try expect.equal(false, try kept.visit(0, before));
        var setup = kept.setup(60, try between(&order, &.{ order[1], order[0] }));
        setup.is_early = true;
        setup.early = early;
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try expect.equal(.going, pair.client.early());
        const id = try pair.client.openEarly(.bidirectional);
        try expect.equal(@as(usize, 3), try pair.client.writeParts(id, &.{"ask"}, .end));
        try pair.handshake();
        try expect.equal(.taken, pair.client.early());
        try expect.equal(.taken, pair.server.early());
        try expectVersion(&pair, order[1]);
        var got: [8]u8 = undefined;
        try expect.equal(@as(usize, 3), (try pair.server.read(id, &got)).data);
        try expect.equalSlices(u8, "ask", got[0..3]);
    }
}
