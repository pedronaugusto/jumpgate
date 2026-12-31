//! ECN's marks on paths that keep them, take them off, set them all, or drop what has one.
const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Marks = @import("Marks.zig");
const Pair = @import("../testing/Pair.zig");
const Role = wire.Role;

const roles = std.enums.values(Role);

fn marking(weather: Pair.Weather) Pair.Setup {
    var setup: Pair.Setup = .{ .weather = weather };
    setup.client.marks = true;
    setup.server.marks = true;
    return setup;
}

/// Has the server send as fast as it goes for so long, `Pair.most_held` ahead of the client. Returns how many bytes came.
fn flow(pair: *Pair, span: time.Span) !u64 {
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
    return got;
}

/// Whether an end's window has fallen since the connection began.
fn hasFallen(pair: *Pair, role: Role) bool {
    return pair.end(role).state.recovery.congestion.recovery != null;
}

test "a path that keeps marks is known to after a round trip, and nothing goes marked where nobody asked" {
    for ([_]Pair.Setup{ marking(.{}), .{} }, [_]Marks.Phase{ .capable, .off }) |setup, phase| {
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        _ = try flow(&pair, .literal("1s"));
        try expect.equal(phase, pair.server.sending().marks);
        try expect.equal(phase == .capable, pair.marked.get(.server) > 100);
        try expect.equal(@as(u64, 0), pair.server.sending().marked);
        try std.testing.expect(!hasFallen(&pair, .server));
        // The client counted them, and none before the handshake was confirmed.
        const came = pair.client.state.acks.getPtrConst(.application).marks;
        try expect.equal(phase == .capable, came.ect0 > 0);
        try std.testing.expect(came.ect0 <= pair.marked.get(.server) and came.ect1 == 0 and came.ce == 0);
    }
}

test "a packet that comes twice counts once, and an ACK that was overtaken is not judged by" {
    for (1..6) |seed| {
        var setup = marking(.{ .doubled = 100, .jitter = .literal("15ms") });
        setup.seed = seed;
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        _ = try flow(&pair, .literal("2s"));
        // Counted twice there were more than went, and by an older ACK the counts would fall.
        try expect.equal(.capable, pair.server.sending().marks);
        try std.testing.expect(pair.client.state.acks.getPtrConst(.application).marks.ect0 <= pair.marked.get(.server));
    }
}

test "a router that marks what waits long loses next to nothing, and the line stays busy" {
    var dropped: [2]u64 = undefined;
    for (&dropped, [_]bool{ true, false }) |*many, marks| {
        const weather: Pair.Weather = .{ .rate = 1_000_000, .marked_past = .literal("20ms") };
        var pair: Pair = undefined;
        try pair.init(if (marks) marking(weather) else .{ .weather = weather });
        defer pair.deinit();
        try pair.handshake();
        const got = try flow(&pair, .literal("20s"));
        many.* = pair.dropped.get(.server);
        try expect.equal(marks, pair.server.sending().marked > 0);
        // Of the twenty million bytes the line carries.
        try std.testing.expect(got > 14_000_000);
    }
    try std.testing.expect(dropped[1] > 0);
    try std.testing.expect(4 * dropped[0] <= dropped[1]);
}

test "a path that takes marks off, sets them all or drops what has one is marked no more, and all arrives" {
    for ([_]Pair.Weather{ .{ .marks = .bleached }, .{ .marks = .raised }, .{ .marks = .swallowed } }) |weather| {
        var pair: Pair = undefined;
        try pair.init(marking(weather));
        defer pair.deinit();
        try pair.handshake();
        try std.testing.expect(try flow(&pair, .literal("5s")) > 1_000_000);
        for (roles) |role| {
            // The client had little to send: it may still be at the test.
            if (role == .client and pair.end(role).sending().marks == .testing) continue;
            try expect.equal(.failed, pair.end(role).sending().marks);
        }
        try expect.equal(@as(u64, 0), pair.server.sending().marked);
        // The packets of the test, and those that went before its answer came.
        const marked = pair.marked.get(.server);
        try std.testing.expect(marked <= 10);
        _ = try flow(&pair, .literal("1s"));
        try expect.equal(marked, pair.marked.get(.server));
        // Marks on everything are no sign of congestion. What is dropped cannot be told from it.
        if (weather.marks != .swallowed) try std.testing.expect(!hasFallen(&pair, .server));
    }
}

test "a path that begins to drop what is marked is noticed, and all goes on" {
    var pair: Pair = undefined;
    try pair.init(marking(.{}));
    defer pair.deinit();
    try pair.handshake();
    _ = try flow(&pair, .literal("1s"));
    try expect.equal(.capable, pair.server.sending().marks);
    pair.weather.marks = .swallowed;
    _ = try flow(&pair, .literal("5s"));
    try expect.equal(.failed, pair.server.sending().marks);
    try std.testing.expect(try flow(&pair, .literal("2s")) > 100_000);
}

test "on the way to another address marks are tested anew" {
    var pair: Pair = undefined;
    try pair.init(marking(.{ .marks = .bleached }));
    defer pair.deinit();
    try pair.handshake();
    _ = try flow(&pair, .literal("1s"));
    try expect.equal(.failed, pair.server.sending().marks);
    const elsewhere: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 50_000 } };
    pair.addresses.set(.client, elsewhere);
    pair.weather.marks = .kept;
    pair.client.ping();
    while (!pair.server.peerAddress().eql(&elsewhere) or !pair.server.isAddressProven()) try pair.step();
    _ = try flow(&pair, .literal("1s"));
    try expect.equal(.capable, pair.server.sending().marks);
}

/// Marks after so many packets of the test, at the time 0.
fn begun(many: usize) Marks {
    var marks: Marks = .{ .phase = .testing };
    for (0..many) |_| {
        std.debug.assert(marks.wants(.epoch));
        marks.sent(.epoch, .literal("100ms"));
    }
    return marks;
}

test "the test is ten packets or three probe timeouts, and ends once the fate of all is known" {
    var marks = begun(10);
    try std.testing.expect(!marks.wants(.epoch));
    for (0..9) |number| marks.lost(.epoch, @intCast(number), 1200, 10); // safe: below ten
    try expect.equal(.testing, marks.phase);
    marks.lost(.epoch, 9, 1200, 10);
    try expect.equal(.failed, marks.phase);
    // Two were sent in the time there was, and lost.
    marks = begun(2);
    for (0..2) |number| marks.lost(.epoch, @intCast(number), 1200, 2); // safe: below two
    try std.testing.expect(marks.wants(.fromRaw(299_999_999)));
    try std.testing.expect(!marks.wants(.fromRaw(300_000_000)));
    try expect.equal(.failed, marks.phase);
}

test "counts that cannot be true end it, and those of one path are no fault of the next" {
    const Case = struct { counts: ?wire.ack.EcnCounts, many: u32, phase: Marks.Phase };
    for ([_]Case{
        .{ .counts = .{ .ect0 = 4, .ect1 = 0, .ce = 0 }, .many = 4, .phase = .capable },
        // An ACK before it was lost.
        .{ .counts = .{ .ect0 = 4, .ect1 = 0, .ce = 0 }, .many = 2, .phase = .capable },
        .{ .counts = .{ .ect0 = 1, .ect1 = 0, .ce = 3 }, .many = 4, .phase = .capable },
        // The peer does not say, one has no mark any more, one has another, and more came than went.
        .{ .counts = null, .many = 1, .phase = .failed },
        .{ .counts = .{ .ect0 = 3, .ect1 = 0, .ce = 0 }, .many = 4, .phase = .failed },
        .{ .counts = .{ .ect0 = 4, .ect1 = 1, .ce = 0 }, .many = 4, .phase = .failed },
        .{ .counts = .{ .ect0 = 11, .ect1 = 0, .ce = 0 }, .many = 4, .phase = .failed },
        .{ .counts = .{ .ect0 = std.math.maxInt(u62), .ect1 = 0, .ce = std.math.maxInt(u62) }, .many = 4, .phase = .failed },
        // No marked packet was among those acknowledged.
        .{ .counts = null, .many = 0, .phase = .testing },
    }) |case| {
        var marks = begun(10);
        const is_congested = marks.heard(.epoch, case.counts, case.many);
        try expect.equal(case.phase, marks.phase);
        try expect.equal(case.phase == .capable and case.counts.?.ce > 0, is_congested);
    }
    var marks = begun(10);
    _ = marks.heard(.epoch, .{ .ect0 = 4, .ect1 = 0, .ce = 0 }, 4);
    try std.testing.expect(marks.heard(.epoch, .{ .ect0 = 5, .ect1 = 0, .ce = 1 }, 2));
    try expect.equal(@as(u64, 1), marks.congested);
    // A count that falls.
    try std.testing.expect(!marks.heard(.epoch, .{ .ect0 = 4, .ect1 = 0, .ce = 3 }, 1));
    try expect.equal(.failed, marks.phase);
    marks.restart();
    marks.sent(.epoch, .literal("100ms"));
    try std.testing.expect(!marks.heard(.epoch, .{ .ect0 = 5, .ect1 = 0, .ce = 3 }, 1));
    try expect.equal(.capable, marks.phase);
}
