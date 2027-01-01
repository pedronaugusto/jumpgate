//! Early data (0-RTT): what goes before the handshake is done, what a server makes of it, and what it may not hold.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Connection = @import("Connection.zig");
const Event = @import("Event.zig").Event;
const Pair = @import("../testing/Pair.zig");
const Streams = @import("Streams.zig");
const StreamId = wire.StreamId;
const ReplayGuard = cloak.tls.quic.ReplayGuard;

const gpa = std.testing.allocator;

/// The calendar's time so many seconds after the tests' own.
fn at(seconds: i64) std.Io.Timestamp {
    return Pair.wall.toTimestamp().addDuration(.fromSeconds(seconds));
}

/// A guard's own randomness: guards of the same are the same.
fn seed(byte: u8) [32]u8 {
    return @splat(byte);
}

/// What outlasts a connection on both sides. A guard takes nothing in its first seconds, so it is a minute old.
const Kept = struct {
    cache: cloak.tls.SessionCache,
    tickets: cloak.tls.TicketKeys,
    guard: ReplayGuard,

    fn init(kept: *Kept) !void {
        kept.cache = try .init(gpa, .{});
        errdefer kept.cache.deinit();
        kept.tickets = try .init(gpa, .{});
        errdefer kept.tickets.deinit();
        try kept.tickets.rotate(&seed(1), at(-60));
        kept.guard = try .init(gpa, .{}, &seed(1), at(-60));
    }

    fn deinit(kept: *Kept) void {
        kept.guard.deinit();
        kept.tickets.deinit();
        kept.cache.deinit();
        kept.* = undefined;
    }

    /// `how`, with what is kept, and the word for early data on both sides, so many seconds after the tests begin.
    fn setup(kept: *Kept, seconds: i64, how: Pair.Setup) Pair.Setup {
        var made = how;
        made.cache = &kept.cache;
        made.tickets = &kept.tickets;
        made.is_early = true;
        made.early = .{ .guard = &kept.guard, .takes_unproven = true };
        made.client.wall = at(seconds);
        made.server.wall = at(seconds);
        return made;
    }

    /// The connection before: it leaves the client two sessions.
    fn visit(kept: *Kept, how: Pair.Setup) !void {
        var pair: Pair = undefined;
        try pair.init(kept.setup(0, how));
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("3s"));
        try expect.equal(.none, pair.client.early());
        try expect.equal(.none, pair.server.early());
    }
};

/// Reads a whole stream that has ended, and expects these bytes.
fn expectAll(connection: *Connection, id: StreamId, bytes: []const u8) !void {
    var got: [8192]u8 = undefined;
    var many: usize = 0;
    while (true) switch (try connection.read(id, got[many..])) {
        .data => |count| many += count,
        .end => break,
        .empty => return error.NotAllCame,
        .reset => return error.WasReset,
    };
    try expect.equalSlices(u8, bytes, got[0..many]);
}

fn openAndSay(connection: *Connection, bytes: []const u8) !StreamId {
    const id = try connection.openEarly(.bidirectional);
    try expect.equal(bytes.len, try connection.writeParts(id, &.{bytes}, .end));
    return id;
}

fn sinceStart(pair: *const Pair) time.Span {
    return time.between(time.Instant.epoch.saturatingAdd(.literal("1h")), pair.now);
}

test "a client that comes back asks with its first word, and is answered after one round trip" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    var pair: Pair = undefined;
    try pair.init(kept.setup(60, .{}));
    defer pair.deinit();
    try expect.equal(Event{ .early = .ready }, pair.client.next().?);
    try expect.equal(.going, pair.client.early());
    // Without the word a stream waits for the handshake, and is told of then.
    try expect.failure(error.StreamLimitReached, pair.client.open(.unidirectional));
    try expect.equal(@as(u64, 0), pair.client.openable(.unidirectional));
    const id = try openAndSay(&pair.client, "ask");
    try expect.equal(true, try pair.client.isEarly(id));
    // No datagram is early.
    try expect.failure(error.TooLarge, pair.client.sendDatagram(pair.now, "tick", .{}));
    try expect.equal(Event{ .early = .ready }, try pair.wait(.server, .early));
    try std.testing.expect(sinceStart(&pair).compare(.literal("25ms")) == .lt);
    try expect.equal(id, (try pair.wait(.server, .opened)).opened);
    try expect.equal(true, try pair.server.isEarly(id));
    try std.testing.expect(pair.server.info() == null and !pair.server.isAddressProven());
    try expectAll(&pair.server, id, "ask");
    try expect.equal(@as(usize, 6), try pair.server.writeParts(id, &.{"answer"}, .end));
    try expect.equal(Event{ .early = .taken }, try pair.wait(.client, .early));
    try expect.equal(.taken, pair.client.early());
    try expect.equal(Event{ .more_streams = .unidirectional }, try pair.wait(.client, .more_streams));
    _ = try pair.wait(.client, .readable);
    try expectAll(&pair.client, id, "answer");
    try std.testing.expect(sinceStart(&pair).compare(.literal("45ms")) == .lt);
    try pair.handshake();
    try expect.equal(.taken, pair.server.early());
    try std.testing.expect(pair.client.info().?.resumed and pair.server.info().?.resumed);
    const later = try pair.client.open(.bidirectional);
    try expect.equal(false, try pair.client.isEarly(later));
    try expect.equal(@as(usize, 1), try pair.client.write(later, "x"));
    while (true) if ((try pair.wait(.server, .opened)).opened == later) break;
    try expect.equal(false, try pair.server.isEarly(later));
}

test "of refused early data the server heard nothing, and the client's streams begin anew" {
    // What a server has to refuse for.
    const Case = enum { unknown_ticket, other_guard, other_context, lower_limit, fewer_streams, smaller_datagrams, no_guard, another_hello, young_guard, unproven_address };
    for (std.enums.values(Case)) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        var kept: Kept = undefined;
        try kept.init();
        defer kept.deinit();
        try kept.visit(.{});
        var others: cloak.tls.TicketKeys = try .init(gpa, .{});
        defer others.deinit();
        try others.rotate(&seed(2), at(0));
        const is_young = case == .young_guard;
        var other: ReplayGuard = try .init(gpa, .{}, &seed(if (is_young) 1 else 2), at(if (is_young) 59 else -60));
        defer other.deinit();
        var setup = kept.setup(60, .{});
        switch (case) {
            .unknown_ticket => setup.tickets = &others,
            .other_guard, .young_guard => setup.early.?.guard = &other,
            .other_context => setup.early.?.context = "other settings",
            .lower_limit => setup.server.streams.connection_window -= 1,
            .fewer_streams => setup.server.streams.bidirectional -= 1,
            .smaller_datagrams => setup.server.max_datagram_frame_size -= 1,
            .no_guard => setup.early = null,
            .another_hello => setup.server_groups = &.{.p256},
            .unproven_address => setup.early.?.takes_unproven = false,
        }
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        const id = try openAndSay(&pair.client, "ask");
        // Of these two the application says itself when it is done with them. One that goes one way does not count.
        try pair.client.hold(id);
        try pair.client.hold(try pair.client.openEarly(.bidirectional));
        try pair.client.hold(try pair.client.openEarly(.unidirectional));
        // Whatever the first words of the server look like, the client hears of it when the server is proven.
        while (true) {
            const event = pair.client.next() orelse {
                try pair.step();
                continue;
            };
            if (event == .connected) return error.NotTold;
            if (event != .early or event.early != .refused) continue;
            break;
        }
        try std.testing.expect(pair.client.info() != null);
        try expect.equal(.refused, pair.client.early());
        try expect.failure(error.UnknownStream, pair.client.write(id, "more"));
        try expect.equal(false, pair.client.isSettled());
        pair.client.letGoRefused();
        try expect.equal(false, pair.client.isSettled());
        pair.client.letGoRefused();
        try expect.equal(true, pair.client.isSettled());
        try pair.handshake();
        while (pair.server.next()) |event| try std.testing.expect(event != .opened and event != .early);
        // The next is the first there ever was.
        const again = try pair.client.open(.bidirectional);
        try expect.equal(id, again);
        try expect.equal(@as(usize, 3), try pair.client.writeParts(again, &.{"ask"}, .end));
        while (pair.server.state.streams.by_id.count() == 0) try pair.step();
        try pair.pass(.literal("100ms"));
        try expect.equal(false, try pair.server.isEarly(again));
        try expectAll(&pair.server, again, "ask");
        // Nothing of the refused took part of the window with it.
        try expect.equal(@as(u64, 0), pair.client.state.recovery.in_flight);
    }
}

test "early data goes by the limits that were remembered, and on by what the server says now" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    var small = Pair.settings(2);
    small.streams.window = 1000;
    small.streams.connection_window = 1500;
    small.streams.bidirectional = 2;
    try kept.visit(.{ .server = small });
    var pair: Pair = undefined;
    try pair.init(kept.setup(60, .{}));
    defer pair.deinit();
    const zeros: [4000]u8 = @splat(0);
    const first = try pair.client.openEarly(.bidirectional);
    const second = try pair.client.openEarly(.bidirectional);
    try expect.failure(error.StreamLimitReached, pair.client.openEarly(.bidirectional));
    try expect.equal(@as(usize, 1000), try pair.client.write(first, &zeros));
    try expect.equal(@as(usize, 500), try pair.client.write(second, &zeros));
    while (pair.client.early() == .going) try pair.step();
    try expect.equal(.taken, pair.client.early());
    try expect.equal(@as(usize, 3000), try pair.client.writeParts(first, &.{zeros[0..3000]}, .end));
    try expect.equal(@as(usize, 3500), try pair.client.writeParts(second, &.{zeros[0..3500]}, .end));
    _ = try pair.client.open(.bidirectional);
    var writable: [2]bool = @splat(false);
    while (pair.client.next()) |event| switch (event) {
        .writable => |id| writable[if (id == first) 0 else 1] = true,
        else => {},
    };
    try std.testing.expect(writable[0] and writable[1]);
    try pair.pass(.literal("200ms"));
    for ([_]StreamId{ first, second }) |id| try expectAll(&pair.server, id, &zeros);
}

test "a server that takes early data and allows less than it had said breaks the protocol" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    var setup = kept.setup(60, .{});
    setup.server.streams.bidirectional = 1;
    var pair: Pair = undefined;
    try pair.init(setup);
    defer pair.deinit();
    _ = try openAndSay(&pair.client, "ask");
    // It believes that it always allowed so little.
    pair.server.state.handshaking.offer.?.parameters.initial_max_streams_bidi = .literal(100);
    while (pair.client.state.lifetime.isAlive()) try pair.step();
    try expect.equal(.going, pair.client.early());
    try pair.expectFault(.client, error.LimitsLowered, .protocol_violation);
}

test "a reset with a promise goes as early data where the server offered it before" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    var takes: Pair.Setup = .{};
    takes.server.streams.reset_at = true;
    try kept.visit(takes);
    var pair: Pair = undefined;
    try pair.init(kept.setup(60, takes));
    defer pair.deinit();
    const id = try pair.client.openEarly(.unidirectional);
    try expect.equal(@as(usize, 6), try pair.client.write(id, "header"));
    try pair.client.resetStreamAt(id, 7, .written);
    while (pair.client.early() == .going) try pair.step();
    try expect.equal(.taken, pair.client.early());
    try pair.pass(.literal("200ms"));
    var got: [16]u8 = undefined;
    try expect.equal(Streams.Copied{ .data = 6 }, try pair.server.read(id, &got));
    try expect.equalSlices(u8, "header", got[0..6]);
    try expect.equal(Streams.Copied{ .reset = 7 }, try pair.server.read(id, &got));
}

test "a server that offers such a reset for the first time is sent none before it says so" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    var setup = kept.setup(60, .{});
    setup.server.streams.reset_at = true;
    var pair: Pair = undefined;
    try pair.init(setup);
    defer pair.deinit();
    const id = try pair.client.openEarly(.unidirectional);
    try expect.equal(@as(usize, 6), try pair.client.write(id, "header"));
    try expect.failure(error.ResetAtUnsupported, pair.client.resetStreamAt(id, 7, .written));
    try pair.handshake();
    try expect.equal(.taken, pair.client.early());
    try pair.client.resetStreamAt(id, 7, .written);
}

test "a server that offers such a reset no more refuses early data, and breaks the protocol where it takes it" {
    for ([_]bool{ false, true }) |is_taken| {
        var kept: Kept = undefined;
        try kept.init();
        defer kept.deinit();
        var takes: Pair.Setup = .{};
        takes.server.streams.reset_at = true;
        try kept.visit(takes);
        var pair: Pair = undefined;
        try pair.init(kept.setup(60, .{}));
        defer pair.deinit();
        _ = try openAndSay(&pair.client, "ask");
        if (!is_taken) {
            while (pair.client.early() == .going) try pair.step();
            try expect.equal(.refused, pair.client.early());
            continue;
        }
        // It believes that it offers it still.
        pair.server.state.handshaking.offer.?.parameters.reset_stream_at = true;
        while (pair.client.state.lifetime.isAlive()) try pair.step();
        try pair.expectFault(.client, error.LimitsLowered, .protocol_violation);
    }
}

test "early packets that overtake the hello are kept for it, and only where they can be of use" {
    const Case = enum { taken, no_guard, unproven_address };
    const bytes: [5000]u8 = @splat(7);
    for (std.enums.values(Case)) |case| {
        errdefer std.debug.print("{t}\n", .{case});
        var kept: Kept = undefined;
        try kept.init();
        defer kept.deinit();
        try kept.visit(.{});
        const takes = case == .taken;
        var setup = kept.setup(60, .{});
        switch (case) {
            .taken => {},
            .no_guard => setup.early = null,
            .unproven_address => setup.early.?.takes_unproven = false,
        }
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        const id = try openAndSay(&pair.client, &bytes);
        try pair.pump();
        // The hello's first datagram is overtaken by all others.
        pair.flights.items[0].at = pair.now.saturatingAdd(.literal("22ms"));
        try pair.pass(.literal("21ms"));
        try std.testing.expect(pair.server.next() == null);
        try expect.equal(takes, pair.server.state.too_soon.len() > 0);
        try pair.pass(.literal("1ms"));
        try expect.equal(@as(usize, 0), pair.server.state.too_soon.len());
        if (takes) try expectAll(&pair.server, id, &bytes);
        try pair.handshake();
        const stands: Connection.Early = switch (case) {
            .taken => .taken,
            .no_guard => .none,
            .unproven_address => .refused,
        };
        try expect.equal(stands, pair.server.early());
    }
}

test "a frame that cannot be early closes the connection" {
    // ACK, CRYPTO, NEW_TOKEN, RETIRE_CONNECTION_ID, PATH_RESPONSE and HANDSHAKE_DONE (RFC 9000 §12.5).
    const payloads = [_][]const u8{ "\x02\x00\x00\x00\x00", "\x06\x00\x01x", "\x07\x01x", "\x19\x00", "\x1b12345678", "\x1e" };
    for (payloads) |payload| {
        errdefer std.debug.print("frame {x}\n", .{payload[0]});
        var kept: Kept = undefined;
        try kept.init();
        defer kept.deinit();
        try kept.visit(.{});
        var pair: Pair = undefined;
        try pair.init(kept.setup(60, .{}));
        defer pair.deinit();
        while (pair.server.early() != .going) try pair.step();
        try pair.forgeIn(.client, .zero_rtt, payload);
        try pair.expectFault(.server, error.FrameNotAllowed, .protocol_violation);
    }
}

test "an address that sent early data gets three times what came from it, until it is proven" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    var pair: Pair = undefined;
    try pair.init(kept.setup(60, .{}));
    defer pair.deinit();
    const id = try openAndSay(&pair.client, "all of it, please");
    _ = try pair.wait(.server, .opened);
    const zeros: [100_000]u8 = @splat(0);
    try expect.equal(zeros.len, try pair.server.write(id, &zeros));
    // Nothing of the client's comes for a while.
    const came = pair.bytes.get(.client);
    try pair.pump();
    pair.loseTo(.client);
    try pair.pass(.literal("10ms"));
    try std.testing.expect(!pair.server.isAddressProven());
    try std.testing.expect(pair.bytes.get(.server) <= 3 * came);
    // It answers all the same.
    try std.testing.expect(pair.bytes.get(.server) > 1200);
    try pair.handshake();
}

test "after a Retry early data goes again, under new numbers, and is taken as from any proven address" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    const retry_id = Pair.id("retry id");
    var setup = kept.setup(60, .{ .retry = retry_id });
    setup.early.?.takes_unproven = false;
    var pair: Pair = undefined;
    try pair.init(setup);
    defer pair.deinit();
    const id = try openAndSay(&pair.client, "ask");
    try pair.pump();
    pair.loseAll();
    const before = pair.client.state.recovery.number(.application).?;
    var answer: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&answer);
    const header: wire.packet.RetryHeader = .{ .destination = Pair.client_id, .source = retry_id, .token = "come again" };
    try header.write(&w);
    const tag = try cloak.tls.quic.retry.tag(.v1, Pair.original.slice(), w.buffered());
    try w.writeAll(&tag);
    pair.bring(.client, w.buffered());
    // It is no word on early data.
    try expect.equal(.going, pair.client.early());
    try expect.equal(id, (try pair.wait(.server, .opened)).opened);
    try expectAll(&pair.server, id, "ask");
    const lowest = pair.server.state.acks.getPtrConst(.application).ranges.constItems();
    try std.testing.expect(lowest[lowest.len - 1].smallest.int() >= before.int());
    try pair.handshake();
    try expect.equal(.taken, pair.client.early());
}

test "a connection that ends before the verdict says of early data that nobody knows" {
    for ([_]bool{ true, false }) |is_version| {
        var kept: Kept = undefined;
        try kept.init();
        defer kept.deinit();
        try kept.visit(.{});
        var pair: Pair = undefined;
        try pair.init(kept.setup(60, .{}));
        defer pair.deinit();
        const id = try openAndSay(&pair.client, "ask");
        try pair.pump();
        if (is_version) {
            var buffer: [64]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buffer);
            const offer = [_]wire.Version{@fromBackingInt(@as(u32, 0x6b33_43cf))};
            const negotiation: wire.invariant.Offer = .{ .destination = Pair.client_id.slice(), .source = Pair.original.slice(), .versions = &offer };
            try negotiation.write(&w);
            pair.bring(.client, w.buffered());
        } else pair.client.close(pair.now, 7, "enough");
        try expect.equal(.going, pair.client.early());
        try expect.failure(error.ConnectionClosed, pair.client.write(id, "more"));
        while (pair.client.next()) |event| try std.testing.expect(event != .early or event.early == .ready);
    }
}

test "an ACK of early data that was refused is a lie" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    var pair: Pair = undefined;
    var setup = kept.setup(60, .{});
    setup.early = null;
    try pair.init(setup);
    defer pair.deinit();
    _ = try openAndSay(&pair.client, "ask");
    try pair.handshake();
    _ = try openAndSay(&pair.client, "ask again");
    try pair.pass(.literal("1s"));
    const largest = pair.client.state.recovery.largestAcknowledged(.application).?;
    try std.testing.expect(largest.int() > 0);
    // Number 0 was early.
    try pair.forge(.server, .application, "\x02\x00\x00\x00\x00");
    try pair.expectFault(.client, error.AcknowledgedUnsent, .protocol_violation);
}

test "a datagram another client sends early is read once the handshake is done" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    var pair: Pair = undefined;
    try pair.init(kept.setup(60, .{}));
    defer pair.deinit();
    while (pair.server.early() != .going) try pair.step();
    try pair.forgeIn(.client, .zero_rtt, "\x30tick");
    try std.testing.expect(!pair.server.hasDatagrams() and pair.server.readDatagram() == null);
    while (pair.server.next()) |event| try std.testing.expect(event != .datagrams);
    try pair.handshake();
    _ = try pair.wait(.server, .datagrams);
    try expect.equalSlices(u8, "tick", pair.server.readDatagram().?.bytes);
}

test "whoever sends a client's first words a second time is not heard" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    var pair: Pair = undefined;
    try pair.init(kept.setup(60, .{}));
    defer pair.deinit();
    _ = try openAndSay(&pair.client, "ask");
    // The same server meets the copy as another client.
    var copy: Pair = undefined;
    try copy.init(kept.setup(60, .{}));
    defer copy.deinit();
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    while (pair.client.send(pair.now, &buffer)) |outgoing| {
        var seen: [Connection.max_datagram_size]u8 = undefined;
        @memcpy(seen[0..outgoing.bytes.len], outgoing.bytes);
        pair.bring(.server, outgoing.bytes);
        copy.bring(.server, seen[0..outgoing.bytes.len]);
    }
    try expect.equal(.going, pair.server.early());
    try expect.equal(.none, copy.server.early());
    while (copy.server.next()) |event| try std.testing.expect(event != .early and event != .opened);
}

test "early data arrives once and whole over a network that loses, doubles and turns around packets" {
    const bytes: [5000]u8 = @splat(9);
    for (1..13) |chance| {
        errdefer std.debug.print("seed {d}\n", .{chance});
        var kept: Kept = undefined;
        try kept.init();
        defer kept.deinit();
        try kept.visit(.{ .seed = chance });
        var pair: Pair = undefined;
        try pair.init(kept.setup(60, .{ .seed = chance, .weather = .{ .lost = 15, .doubled = 10, .jitter = .literal("15ms") } }));
        defer pair.deinit();
        const id = try openAndSay(&pair.client, &bytes);
        try pair.handshake();
        try expect.equal(.taken, pair.client.early());
        while (try pair.client.held(id) > 0) try pair.step();
        try expectAll(&pair.server, id, &bytes);
        try expect.equal(@as(u64, 1), pair.server.state.streams.remote.get(.bidirectional).opened);
    }
}

test "nothing goes as early data once a 1-RTT packet of the server's was read, though early data was lost" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    var pair: Pair = undefined;
    try pair.init(kept.setup(60, .{}));
    defer pair.deinit();
    const bytes: [4000]u8 = @splat(5);
    const id = try openAndSay(&pair.client, &bytes);
    try pair.pump();
    const last = pair.flights.pop().?;
    defer gpa.free(last.bytes);
    try expect.equal(true, try hasEarly(last.bytes));
    // When a datagram arrives at the server that left as the client read the first such packet.
    var from: ?time.Instant = null;
    while (pair.client.state.streams.by_id.get(id).?.sending.?.buffer.held() > 0) {
        try pair.step();
        if (from == null and pair.client.state.acks.getPtrConst(.application).largest() != null) from = pair.now.saturatingAdd(pair.weather.delay);
        const since = from orelse continue;
        for (pair.flights.items) |flight| {
            if (flight.to != .server or flight.at.compare(since) != .gt) continue;
            try expect.equal(false, try hasEarly(flight.bytes));
        }
    }
    try std.testing.expect(from != null);
    // The lost bytes went again.
    try expectAll(&pair.server, id, &bytes);
}

/// Whether a datagram for the server has a 0-RTT packet in it.
fn hasEarly(datagram: []u8) !bool {
    var packets: wire.packet.Packets = .init(datagram, .clamp(Pair.server_id.len()));
    while (try packets.next()) |packet| {
        if (packet == .sealed and packet.sealed.type == .zero_rtt) return true;
    }
    return false;
}

test "an early packet that 1-RTT packets overtook is read for three probe timeouts, and no longer" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    var pair: Pair = undefined;
    try pair.init(kept.setup(60, .{}));
    defer pair.deinit();
    const bytes: [4000]u8 = @splat(5);
    const id = try openAndSay(&pair.client, &bytes);
    try pair.pump();
    const last = pair.flights.items.len - 1;
    pair.flights.items[last].at = pair.now.saturatingAdd(.literal("75ms"));
    try pair.pass(.literal("70ms"));
    try std.testing.expect(pair.server.isConfirmed() and pair.server.state.keyring.canReadEarly());
    try pair.pass(.literal("1s"));
    try expectAll(&pair.server, id, &bytes);
    try std.testing.expect(!pair.server.state.keyring.canReadEarly());
    // It said so by itself: nothing had to come for that.
    try std.testing.expect(pair.server.state.keyring.deadline() == null);
}

test "where the hello seems lost early data goes again with it" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    try kept.visit(.{});
    var pair: Pair = undefined;
    try pair.init(kept.setup(60, .{}));
    defer pair.deinit();
    const id = try openAndSay(&pair.client, "ask");
    try pair.pump();
    pair.loseAll();
    const first = pair.datagrams.get(.client);
    while (pair.datagrams.get(.client) == first) try pair.step();
    // The two go together, so the server has both at once.
    try expect.equal(id, (try pair.wait(.server, .opened)).opened);
    try std.testing.expect(!pair.server.isAddressProven());
    try expectAll(&pair.server, id, "ask");
}

test "a session of a connection without the word is not used for early data" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    for (0..2) |times| {
        var setup = kept.setup(@intCast(60 * times), .{}); // safe: below 2
        setup.is_early = times > 0;
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try std.testing.expect(pair.client.next() == null);
        try expect.equal(.none, pair.client.early());
        try expect.failure(error.ConnectionClosed, pair.client.openEarly(.bidirectional));
        try pair.handshake();
        try pair.pass(.literal("1s"));
        try expect.equal(times > 0, pair.client.info().?.resumed);
        try expect.equal(.none, pair.client.early());
        // It is the same call from here on.
        try expect.equal(false, try pair.client.isEarly(try pair.client.openEarly(.bidirectional)));
    }
}

test "a client that finishes with early data waits for the server to have it, and says where it was refused" {
    for ([_]bool{ true, false }) |takes| {
        var kept: Kept = undefined;
        try kept.init();
        defer kept.deinit();
        try kept.visit(.{});
        var setup = kept.setup(60, .{});
        if (!takes) setup.early = null;
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        _ = try openAndSay(&pair.client, "the end");
        pair.client.finish(pair.now, 7, "", .literal("5s"));
        const ending = (try pair.wait(.client, .closed)).closed;
        if (takes) {
            try expect.equal(@as(u62, 7), ending.here.application);
        } else try std.testing.expect(ending == .unfinished);
    }
}

test "a server's early options are looked at before a client comes" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    const long: [129]u8 = @splat('x');
    var pair: Pair = undefined;
    var setup = kept.setup(0, .{});
    setup.early.?.context = &long;
    try expect.failure(error.InvalidOptions, pair.init(setup));
    setup.early.?.context = long[0..128];
    try pair.init(setup);
    pair.deinit();
    setup.tickets = null;
    try expect.failure(error.InvalidOptions, pair.init(setup));
}
