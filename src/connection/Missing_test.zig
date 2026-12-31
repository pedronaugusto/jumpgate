//! Packets that come after all, on a network that lets them overtake each other.
const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Connection = @import("Connection.zig");
const Cubic = @import("Cubic.zig");
const Missing = @import("Missing.zig");
const Rtt = @import("Rtt.zig");
const Pair = @import("../testing/Pair.zig");

const gpa = std.testing.allocator;

fn at(milliseconds: i64) time.Instant {
    return time.Instant.epoch.saturatingAdd(time.Span.literal("1ms").saturatingMul(milliseconds));
}

fn packet(number: u62) Missing.Packet {
    return .{ .number = number, .at = .epoch, .size = 1200, .is_marked = false, .is_telling = true };
}

test "after sixteen losses a packet is given what those needed that came late since, and as little as at first for none" {
    var missing: Missing = .{};
    const window: Cubic = .init(1200);
    // Before the first round trip is measured 333 ms are taken for it.
    const rtt: Rtt = .{};
    const went = at(1000);
    missing.cameLate(at(1373), 1, went, 40, &rtt);
    try expect.equalDeep(Missing.Need{ .apart = 40, .stretch = .literal("40ms") }, missing.need);
    for (0..16) |_| missing.begin(&window, .application, 0);
    // It came within those sixteen, so it counts for the next sixteen too.
    missing.cameLate(at(1343), 50, went, 59, &rtt);
    missing.cameLate(at(1338), 51, went, 54, &rtt);
    for (0..15) |_| missing.begin(&window, .application, 0);
    try expect.equalDeep(Missing.Need{ .apart = 40, .stretch = .literal("40ms") }, missing.need);
    missing.begin(&window, .application, 0);
    try expect.equalDeep(Missing.Need{ .apart = 10, .stretch = .literal("10ms") }, missing.need);
    // One that was overtaken by its neighbour and took less than a round trip needs no more than any.
    missing.cameLate(at(1200), 60, went, 61, &rtt);
    for (0..16) |_| missing.begin(&window, .application, 0);
    try expect.equalDeep(Missing.Need{}, missing.need);
}

test "a packet is waited for a round trip and what the path needs, nine eighths at least and three probe timeouts at most" {
    const rtt: Rtt = .{ .latest = .literal("80ms"), .smoothed = .literal("60ms"), .variation = .literal("5ms") };
    // Nine eighths of 80 ms, and three times 60 and four times 5.
    for ([_]time.Span{ time.zero, .literal("5ms"), .literal("50ms"), .literal("159ms"), .literal("161ms"), .literal("10s") }, [_]time.Span{
        .literal("90ms"), .literal("90ms"), .literal("130ms"), .literal("239ms"), .literal("240ms"), .literal("240ms"),
    }) |stretch, wanted| {
        const missing: Missing = .{ .need = .{ .stretch = stretch } };
        try expect.equal(wanted, missing.delay(&rtt));
    }
    // Never less than a timer can tell, however near the peer is.
    const near: Rtt = .{ .latest = .literal("100us"), .smoothed = .literal("100us"), .variation = .literal("10us") };
    try expect.equal(@as(time.Span, .literal("1ms")), (Missing{}).delay(&near));
    // A probe would go before the least of these: nothing is overdue sooner.
    try expect.equal(@as(time.Span, .literal("90ms")), Missing.overdueAfter(&rtt));
}

test "a bounded number of packets is remembered, and a loss with more of them stays one" {
    var missing: Missing = .{};
    defer missing.deinit(gpa);
    const window: Cubic = .init(1200);
    for (0..Missing.most + 10) |number| try missing.add(gpa, packet(@intCast(number))); // safe: a few hundred
    try expect.equal(@as(usize, Missing.most), missing.packets.len);
    missing.begin(&window, .application, 10);
    try std.testing.expect(missing.before != null);
    try expect.equal(@as(u32, Missing.most), missing.open);
    missing.begin(&window, .application, 9);
    try std.testing.expect(missing.before == null);
    // One of the last loss gives way to a newer one.
    missing.begin(&window, .application, 10);
    try missing.add(gpa, packet(Missing.most + 10));
    try std.testing.expect(missing.before == null);
}

test "a packet that came after all is forgotten, and the others keep their order" {
    var missing: Missing = .{};
    defer missing.deinit(gpa);
    const window: Cubic = .init(1200);
    for (0..10) |number| try missing.add(gpa, packet(@intCast(number))); // safe: below 10
    missing.begin(&window, .application, 0);
    for ([_]u62{ 2, 7, 0, 9 }) |number| {
        try expect.equal(number, missing.takeOut(.epoch, missing.find(number), 10, &.{}).number);
    }
    for ([_]u62{ 1, 3, 4, 5, 6, 8 }, 0..) |number, place| try expect.equal(number, missing.packets.at(place).number);
    try expect.equal(@as(usize, 6), missing.packets.len);
    try expect.equal(@as(u32, 6), missing.open);
    try expect.equal(@as(u64, 4), missing.returned);
}

test "a loss of the handshake is given back once its packets came, and no other packet gives it back" {
    var missing: Missing = .{};
    defer missing.deinit(gpa);
    const before: Cubic = .init(1200);
    var window = before;
    try std.testing.expect(window.lost(.epoch, .epoch));
    const cut = window;
    missing.addOfHandshake(.initial, packet(0));
    missing.addOfHandshake(.handshake, packet(0));
    missing.begin(&before, .handshake, 0);
    // One of 1-RTT, of the same number, was called lost with it and is back.
    try missing.add(gpa, packet(0));
    missing.takeBack(.epoch, missing.packets.atPtr(0), 1, &.{});
    missing.restore(&window);
    try expect.equalDeep(cut, window);
    // The Initial one is of an earlier loss.
    missing.takeBack(.epoch, &missing.of_handshake.items()[1].packet, 1, &.{});
    missing.restore(&window);
    try expect.equalDeep(before, window);
}

test "after a loss of the handshake nobody will hear of any more the window stays smaller, and doubles again" {
    var missing: Missing = .{};
    defer missing.deinit(gpa);
    const before: Cubic = .init(1200);
    var window = before;
    try std.testing.expect(window.lost(.epoch, .epoch));
    const cut = window.window;
    missing.addOfHandshake(.handshake, packet(2));
    missing.begin(&before, .handshake, 2);
    missing.close(.initial);
    missing.restore(&window);
    try std.testing.expect(!window.isInSlowStart());
    missing.close(.handshake);
    missing.restore(&window);
    try std.testing.expect(window.isInSlowStart());
    try expect.equal(cut, window.window);
    try expect.equal(@as(usize, 0), missing.of_handshake.len());

    // Another loss came before that was known: with its own packets back the window doubles as before the first.
    window = before;
    try std.testing.expect(window.lost(.epoch, .epoch));
    missing.addOfHandshake(.handshake, packet(3));
    missing.begin(&before, .handshake, 3);
    const between = window;
    try std.testing.expect(window.lost(.fromRaw(2), .fromRaw(1)));
    try missing.add(gpa, packet(0));
    missing.begin(&between, .application, 0);
    missing.takeBack(.epoch, missing.packets.atPtr(0), 1, &.{});
    missing.restore(&window);
    try std.testing.expect(window.isInSlowStart());
    try expect.equal(cut, window.window);
}

test "a network that lets the handshake's packets overtake each other costs the connection none of its start" {
    var losses: u32 = 0;
    for (0..200) |seed| {
        var pair: Pair = undefined;
        try pair.init(.{ .seed = seed, .is_client_known = true, .weather = .{ .delay = .literal("5ms"), .jitter = .literal("40ms") } });
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("1s"));
        for ([_]*const Connection{ &pair.client, &pair.server }) |connection| {
            const recovery = &connection.state.recovery;
            losses += recovery.missing.cut;
            // It doubles as if nothing had been.
            try expect.equal(@as(?u64, null), recovery.congestion.threshold);
        }
    }
    // Some were called lost, or this shows nothing.
    try std.testing.expect(losses > 0);
}

/// How many bytes a second the server gets through in so long.
fn rateOn(weather: Pair.Weather, span: time.Span, seed: u64) !struct { f64, u64 } {
    var pair: Pair = undefined;
    try pair.init(.{ .seed = seed, .weather = weather });
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.server.open(.unidirectional);
    const until = pair.now.saturatingAdd(span);
    const bytes: [16 * 1024]u8 = @splat(7);
    var chunk: [16 * 1024]u8 = undefined;
    var got: u64 = 0;
    while (pair.now.compare(until) == .lt) {
        while (try pair.server.held(id) < Pair.most_held and try pair.server.write(id, &bytes) > 0) {}
        try pair.step();
        while (true) switch (pair.client.read(id, &chunk) catch |err| switch (err) {
            // Its first frame has not come.
            error.UnknownStream => break,
            else => |other| return other,
        }) {
            .data => |many| got += many,
            else => break,
        };
    }
    return .{ @as(f64, @floatFromInt(got)) / span.toSeconds(f64), pair.server.sending().returned };
}

/// A way that takes 5 to 45 ms, by chance: a packet may be overtaken by all that went in the 40 ms after it.
const wild: Pair.Weather = .{ .delay = .literal("5ms"), .jitter = .literal("40ms") };

test "a network where most packets overtake each other is used, though nearly all of a round trip is chance" {
    // The mean of six seeds is 2,640 kB a second. With a probe timeout as the bound of the wait it is 410.
    const seeds = 2;
    var mean: f64 = 0;
    for (0..seeds) |seed| {
        const rate, const returned = try rateOn(wild, .literal("4s"), seed);
        try std.testing.expect(returned > 0);
        mean += rate / seeds;
    }
    errdefer std.debug.print("{d:.0} bytes a second\n", .{mean});
    try std.testing.expect(mean > 1_200_000);
}

test "a network where packets overtake each other and some are lost is used" {
    var weather = wild;
    weather.lost = 2;
    const seeds = 6;
    var mean: f64 = 0;
    for (0..seeds) |seed| {
        const rate, _ = try rateOn(weather, .literal("4s"), seed);
        mean += rate / seeds;
    }
    errdefer std.debug.print("{d:.0} bytes a second\n", .{mean});
    // It is 303 kB a second, and 216 with a probe timeout as the bound of the wait.
    try std.testing.expect(mean > 255_000);
}

/// A tick's worth of data, 100 bytes every 16 ms from the server on one stream, and how late each comes.
const Ticks = struct {
    pair: Pair,
    id: wire.StreamId,
    /// When each went that has not come, the oldest first.
    went: std.Deque(time.Instant),
    /// How late those were that came, in milliseconds.
    late: std.ArrayList(i64),
    got: usize,

    fn init(ticks: *Ticks, weather: Pair.Weather, seed: u64) !void {
        ticks.went = .empty;
        ticks.late = .empty;
        ticks.got = 0;
        try ticks.pair.init(.{ .seed = seed, .weather = weather });
        errdefer ticks.pair.deinit();
        try ticks.pair.handshake();
        ticks.id = try ticks.pair.server.open(.unidirectional);
    }

    fn deinit(ticks: *Ticks) void {
        ticks.pair.deinit();
        ticks.went.deinit(gpa);
        ticks.late.deinit(gpa);
    }

    /// Sends so many, a tick apart.
    fn send(ticks: *Ticks, many: usize) !void {
        for (0..many) |_| {
            try expect.equal(@as(usize, 100), try ticks.pair.server.write(ticks.id, &@as([100]u8, @splat(7))));
            try ticks.went.pushBack(gpa, ticks.pair.now);
            for (0..16) |_| try ticks.wait();
        }
    }

    /// Lets a millisecond pass.
    fn wait(ticks: *Ticks) !void {
        const pair = &ticks.pair;
        try pair.pass(.literal("1ms"));
        var chunk: [4096]u8 = undefined;
        while (true) switch (pair.client.read(ticks.id, &chunk) catch |err| switch (err) {
            // Its first frame has not come.
            error.UnknownStream => return,
            else => |other| return other,
        }) {
            .data => |count| {
                ticks.got += count;
                while (ticks.got >= 100) : (ticks.got -= 100) {
                    const went = ticks.went.popFront() orelse return error.MoreCameThanWent;
                    try ticks.late.append(gpa, @divTrunc(time.between(went, pair.now).raw(), 1_000_000));
                }
            },
            else => return,
        };
    }

    /// Waits until all came.
    fn settle(ticks: *Ticks) !void {
        for (0..5000) |_| {
            if (ticks.went.len == 0) return;
            try ticks.wait();
        }
        return error.NeverCame;
    }
};

test "a game's ticks come soon enough on a network where packets are lost and overtake each other" {
    var weather = wild;
    weather.lost = 2;
    const seeds = 6;
    var most: i64 = 0;
    var worst: i64 = 0;
    for (0..seeds) |seed| {
        var ticks: Ticks = undefined;
        try ticks.init(weather, seed);
        defer ticks.deinit();
        try ticks.send(600);
        try ticks.settle();
        const late = ticks.late.items;
        std.mem.sort(i64, late, {}, std.sort.asc(i64));
        most += late[late.len * 99 / 100];
        worst += late[late.len - 1];
    }
    most = @divTrunc(most, seeds);
    worst = @divTrunc(worst, seeds);
    errdefer std.debug.print("one of a hundred after {d} ms, the last after {d}\n", .{ most, worst });
    // They are 111 and 131. Were nothing sent again before it is lost, it would be 130 and 164, and with a probe timeout as
    // the bound of the wait 118 and 151.
    try std.testing.expect(most < 125);
    try std.testing.expect(worst < 142);
}

test "a path that stops letting packets overtake each other has its losses found as soon as any" {
    var weather = wild;
    var ticks: Ticks = undefined;
    try ticks.init(weather, 1);
    defer ticks.deinit();
    const missing = &ticks.pair.server.state.recovery.missing;
    try ticks.send(200);
    try std.testing.expect(missing.need.stretch.compare(time.zero) == .gt);
    weather.jitter = time.zero;
    weather.lost = 10;
    ticks.pair.weather = weather;
    // Sixteen losses may still have some from before, the next sixteen have none. One of ten is lost.
    for (0..100) |_| {
        try ticks.send(10);
        if (missing.need.stretch.eql(time.zero)) break;
    } else return error.NeverForgotten;
    try expect.equal(@as(u62, Missing.packet_threshold), missing.need.apart);
}

test "what is late goes again of a stream that has nothing else to send, and of no datagram" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    const state = &pair.server.state;
    const small = try pair.server.open(.unidirectional);
    try expect.equal(@as(usize, 100), try pair.server.write(small, &@as([100]u8, @splat(1))));
    try pair.server.sendDatagram(pair.now, "once", .{});
    try pair.pump();
    const urgency = state.streams.by_id.get(small).?.urgency;
    try std.testing.expect(!state.streams.isWaiting(urgency) and !state.datagrams.isWaiting());
    try expect.equal(true, try state.onOverdue(.application, .{ .datagram = 0 }));
    try std.testing.expect(!state.datagrams.isWaiting());
    try expect.equal(true, try state.onOverdue(.application, .{ .stream = .{ .id = small, .range = .{ .start = 0, .end = 100 }, .fin = false } }));
    try std.testing.expect(state.streams.isWaiting(urgency));
    // More than the window has room for.
    const large = try pair.server.open(.unidirectional);
    try std.testing.expect(try pair.server.write(large, &@as([64 * 1024]u8, @splat(2))) > 32 * 1024);
    try pair.pump();
    const sending = &state.streams.by_id.get(large).?.sending.?.buffer;
    try std.testing.expect(sending.sent >= 1000 and sending.unsent() > 0);
    try expect.equal(false, try state.onOverdue(.application, .{ .stream = .{ .id = large, .range = .{ .start = 0, .end = 1000 }, .fin = false } }));
    try std.testing.expect(sending.lost.first() == null);
}

test "the end of a download waits a probe timeout for a packet that went while there was more to send, and not for its loss" {
    var client = Pair.settings(1);
    // The window of the path holds the sender back, and not the reader's.
    client.streams.window = 8 * 1024 * 1024;
    client.streams.connection_window = 8 * 1024 * 1024;
    var pair: Pair = undefined;
    try pair.init(.{ .client = client, .weather = .{ .rate = 1_000_000, .row = .literal("10s") } });
    defer pair.deinit();
    try pair.handshake();
    const recovery = &pair.server.state.recovery;
    const id = try pair.server.open(.unidirectional);
    const block: [32 * 1024]u8 = @splat(5);
    var written: usize = 0;
    var got: usize = 0;
    var lost_at: ?time.Instant = null;
    // When the packet would be called lost.
    var until: time.Instant = .epoch;
    var is_whole = false;
    var into: [32 * 1024]u8 = undefined;
    while (true) {
        if (pair.server.state.streams.by_id.get(id)) |stream| {
            const sending = &stream.sending.?;
            if (lost_at == null and sending.buffer.sent > 200_000 and loseLast(&pair, recovery.size.proven)) {
                lost_at = pair.now;
                recovery.missing.need = .{ .apart = Missing.most_apart, .stretch = .literal("10s") };
            }
            // There is more to send until the packet is late, and then no more.
            if (sending.buffer.late.isEmpty()) {
                if (sending.fin == null and sending.buffer.unsent() < block.len) written += try pair.server.write(id, &block);
            } else if (sending.fin == null) {
                until = lost_at.?.saturatingAdd(recovery.missing.delay(&recovery.rtt));
                try pair.server.finishStream(id);
            }
        }
        try pair.step();
        while (!is_whole) switch (pair.client.read(id, &into) catch |err| switch (err) {
            // Nothing of it has come yet.
            error.UnknownStream => break,
            else => |other| return other,
        }) {
            .data => |many| got += many,
            .empty => break,
            .end => is_whole = true,
            .reset => return error.Reset,
        };
        if (is_whole) break;
    }
    try expect.equal(written, got);
    // Nothing was called lost: it came before that.
    try expect.equal(@as(u32, 0), recovery.missing.cut);
    try std.testing.expect(pair.now.compare(until) == .lt);
}

/// Takes the last datagram for the client off the line that is full, or nearly, and holds data: one that asks for the path's
/// size is larger. False where there is none.
fn loseLast(pair: *Pair, full: u16) bool {
    var index = pair.flights.items.len;
    while (index > 0) {
        index -= 1;
        const flight = &pair.flights.items[index];
        if (flight.to != .client or flight.bytes.len > full or flight.bytes.len + 20 < full) continue;
        gpa.free(pair.flights.orderedRemove(index).bytes);
        return true;
    }
    return false;
}

test "packets that do not overtake each other are never taken for late ones, whatever is lost" {
    _, const returned = try rateOn(.{ .lost = 3 }, .literal("2s"), 0);
    try expect.equal(@as(u64, 0), returned);
}
