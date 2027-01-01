//! Two connections against each other: the handshake, streams, datagrams and the end, over good networks and bad.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Connection = @import("Connection.zig");
const Datagrams = @import("Datagrams.zig");
const Stream = @import("Stream.zig");
const Streams = @import("Streams.zig");
const Pair = @import("../testing/Pair.zig");
const Role = wire.Role;
const StreamId = wire.StreamId;

const gpa = std.testing.allocator;

/// The byte every stream of these tests has at `offset`.
fn byteAt(offset: u64) u8 {
    return @truncate((offset *% 0x9e37_79b9_7f4a_7c15) >> 56);
}

fn fill(bytes: []u8, offset: u64) void {
    for (bytes, 0..) |*byte, i| byte.* = byteAt(offset + i);
}

/// Sends a stream's bytes as fast as there is credit.
const Sender = struct {
    role: Role,
    id: StreamId,
    size: u64,
    sent: u64 = 0,
    is_finished: bool = false,

    fn go(sender: *Sender, pair: *Pair) !void {
        const connection = pair.end(sender.role);
        while (sender.sent < sender.size) {
            var chunk: [4096]u8 = undefined;
            const part = chunk[0..@intCast(@min(chunk.len, sender.size - sender.sent))];
            fill(part, sender.sent);
            const taken = try connection.write(sender.id, part);
            sender.sent += taken;
            if (taken < part.len) return;
        }
        if (sender.is_finished) return;
        try connection.finishStream(sender.id);
        sender.is_finished = true;
    }
};

/// Reads a stream and checks every byte of it.
const Receiver = struct {
    role: Role,
    id: StreamId,
    got: u64 = 0,
    is_over: bool = false,

    fn go(receiver: *Receiver, pair: *Pair) !void {
        if (receiver.is_over) return;
        var chunk: [4096]u8 = undefined;
        while (true) {
            const read = pair.end(receiver.role).read(receiver.id, &chunk) catch |err| switch (err) {
                // Its first frame has not come.
                error.UnknownStream => return,
                else => |other| return other,
            };
            switch (read) {
                .data => |many| {
                    for (chunk[0..many], 0..) |byte, i| {
                        if (byte != byteAt(receiver.got + i)) return error.WrongByte;
                    }
                    receiver.got += many;
                },
                .empty => return,
                .end => {
                    receiver.is_over = true;
                    return;
                },
                .reset => return error.WasReset,
            }
        }
    }
};

fn transfer(pair: *Pair, from: Role, size: u64) !void {
    const id = try pair.end(from).open(.unidirectional);
    var sender: Sender = .{ .role = from, .id = id, .size = size };
    var receiver: Receiver = .{ .role = from.peer(), .id = id };
    while (!receiver.is_over) {
        try sender.go(pair);
        try pair.step();
        try receiver.go(pair);
    }
    try expect.equal(size, receiver.got);
}

test "a handshake is done in both ends' view, and says who the server is" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try std.testing.expect(pair.client.info() == null);
    try expect.failure(error.ConnectionClosed, pair.client.open(.bidirectional));
    try pair.handshake();
    try std.testing.expect(pair.client.next().? == .connected);
    try std.testing.expect(pair.client.next().? == .confirmed);
    try std.testing.expect(pair.server.next().? == .connected);
    const info = pair.client.info().?;
    try expect.equal(@as(?u16, 0), info.pin);
    try std.testing.expect(info.peer_authenticated);
    try expect.equalSlices(u8, "test", info.alpn);
    try std.testing.expect(pair.server.info().?.pin == null);
    try std.testing.expect(!pair.client.certificateRequested() and !pair.server.certificateRequested());
    // One round trip and the server's word: a few datagrams, and the first is a full one.
    try std.testing.expect(pair.datagrams.get(.client) <= 6);
    try std.testing.expect(pair.client.sending().newest.compare(.literal("40ms")) != .lt);
    // The keys of the handshake are gone.
    for ([_]Role{ .client, .server }) |role| {
        try std.testing.expect(!pair.end(role).state.keyring.canWrite(.initial));
        try std.testing.expect(!pair.end(role).state.keyring.canWrite(.handshake));
    }
}

test "a server knows its client by the pin of its raw key" {
    var pair: Pair = undefined;
    try pair.init(.{ .is_client_known = true });
    defer pair.deinit();
    try pair.handshake();
    try expect.equal(@as(?u16, 0), pair.server.info().?.pin);
    try std.testing.expect(pair.server.info().?.peer_authenticated);
    try std.testing.expect(pair.client.certificateRequested() and pair.server.certificateRequested());
}

test "a server with another key than the pinned one is refused, and hears why" {
    var pair: Pair = undefined;
    try pair.init(.{ .is_pin_wrong = true });
    defer pair.deinit();
    const ending = (try pair.wait(.client, .closed)).closed;
    try std.testing.expect(ending.fault == error.HandshakeFailed);
    const told = (try pair.wait(.server, .closed)).closed;
    try std.testing.expect(told.peer.transport.code.alert() != null);
    try expect.equal(told.peer.transport.code.alert(), pair.client.alertSent());
    try std.testing.expect(pair.server.alertSent() == null);
    try std.testing.expect(pair.client.info() == null);
    try std.testing.expect(pair.client.echRetryConfigs() == null);
}

test "bytes arrive as they were sent, both ways, whatever the network does" {
    const Case = struct {
        fn run(_: void, case: *shakedown.Case) !void {
            const s = case.source;
            const jitter = shakedown.gen.intRange(s, i64, 0, 60);
            // However long the bad luck lasts, the connection is not to be idle.
            var client = Pair.settings(1);
            var server = Pair.settings(2);
            client.idle = null;
            server.idle = null;
            var pair: Pair = undefined;
            try pair.init(.{
                .client = client,
                .server = server,
                .seed = shakedown.gen.int(s, u64),
                .weather = .{
                    .delay = time.Span.literal("1ms").saturatingMul(shakedown.gen.intRange(s, i64, 1, 80)),
                    .jitter = time.Span.literal("1ms").saturatingMul(jitter),
                    .lost = shakedown.gen.intRange(s, u8, 0, 20),
                    .doubled = shakedown.gen.intRange(s, u8, 0, 20),
                },
            });
            defer pair.deinit();
            try pair.handshake();
            const from: Role = if (shakedown.gen.boolean(s)) .client else .server;
            try transfer(&pair, from, shakedown.gen.intRange(s, u32, 0, 60_000));
            try transfer(&pair, from.peer(), shakedown.gen.intRange(s, u32, 0, 60_000));
            try std.testing.expect(pair.client.state.lifetime.isAlive());
            try std.testing.expect(pair.server.state.lifetime.isAlive());
        }
    };
    try shakedown.check(gpa, {}, Case.run, .{});
}

test "a large transfer grows the windows and fills the line" {
    var pair: Pair = undefined;
    // 10 MB/s and a round trip of 40 ms: 400 kB are on their way at once.
    try pair.init(.{ .weather = .{ .rate = 10e6 } });
    defer pair.deinit();
    try pair.handshake();
    const began = pair.now;
    try transfer(&pair, .server, 20_000_000);
    const took = time.between(began, pair.now).toSeconds(f64);
    try std.testing.expect(took < 4.0);
    try std.testing.expect(pair.server.state.streams.outflow.limit > 20_000_000);
    // With nothing left to send, nothing is held.
    try pair.pass(.literal("1s"));
    try expect.equal(@as(u64, 0), pair.server.state.recovery.in_flight);
    try expect.equal(@as(u64, 0), pair.server.state.streams.outflow.buffered);
    try expect.equal(@as(u64, 0), pair.server.state.streams.outflow.unsent);
}

test "many streams at once each arrive whole, and none is left" {
    var pair: Pair = undefined;
    try pair.init(.{ .weather = .{ .lost = 3, .jitter = .literal("10ms") } });
    defer pair.deinit();
    try pair.handshake();
    var senders: [50]Sender = undefined;
    var receivers: [50]Receiver = undefined;
    for (&senders, &receivers, 0..) |*sender, *receiver, i| {
        const id = try pair.client.open(.unidirectional);
        sender.* = .{ .role = .client, .id = id, .size = 1000 * i };
        receiver.* = .{ .role = .server, .id = id };
    }
    while (true) {
        for (&senders) |*sender| if (!sender.is_finished) try sender.go(&pair);
        try pair.step();
        var left: usize = 0;
        for (&receivers) |*receiver| {
            try receiver.go(&pair);
            if (!receiver.is_over) left += 1;
        }
        if (left == 0) break;
    }
    for (&receivers, 0..) |receiver, i| try expect.equal(@as(u64, 1000 * i), receiver.got);
    try pair.pass(.literal("2s"));
    while (pair.client.next()) |_| {}
    while (pair.server.next()) |_| {}
    try expect.equal(@as(u32, 0), pair.client.state.streams.by_id.count());
    try expect.equal(@as(u32, 0), pair.server.state.streams.by_id.count());
}

test "a write is cut to the credit, and the reader's credit comes apart from its reading" {
    var pair: Pair = undefined;
    var setup: Pair.Setup = .{};
    setup.server.streams = .{ .window = 1000, .max_window = 1000 };
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.client.open(.bidirectional);
    try expect.equal(@as(usize, 1000), try pair.client.credit(id));
    var bytes: [1500]u8 = undefined;
    fill(&bytes, 0);
    try expect.equal(@as(usize, 1000), try pair.client.write(id, &bytes));
    try expect.equal(@as(usize, 0), try pair.client.credit(id));
    // Its own limit holds it back, so it is not among those that wait for what all share.
    try std.testing.expect(pair.client.state.streams.awaited.first == null);
    try expect.equal(id, (try pair.wait(.server, .readable)).readable);
    try expect.equalSlices(u8, bytes[0..1000], (try pair.server.peek(id)).data);
    try pair.server.take(id, 1000);
    // Taken, but not given back.
    try pair.pass(.literal("1s"));
    try expect.equal(@as(usize, 0), try pair.client.credit(id));
    try std.testing.expect(pair.heard(.client, .writable) == null);
    try pair.server.release(id, 1000);
    try expect.equal(id, (try pair.wait(.client, .writable)).writable);
    try expect.equal(@as(usize, 1000), try pair.client.credit(id));
}

test "a header, a body and the end go in one datagram, and a write that is cut short leaves the end out" {
    var pair: Pair = undefined;
    var setup: Pair.Setup = .{};
    setup.server.streams.window = 1000;
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    try pair.pass(.literal("1s"));
    const id = try pair.client.open(.unidirectional);
    const before = pair.datagrams.get(.client);
    try expect.equal(@as(usize, 11), try pair.client.writeParts(id, &.{ "header", "", "body", "!" }, .end));
    try expect.failure(error.StreamEnded, pair.client.write(id, "more"));
    try pair.pump();
    try expect.equal(before + 1, pair.datagrams.get(.client));
    try expect.equal(id, (try pair.wait(.server, .opened)).opened);
    var bytes: [2000]u8 = undefined;
    try expect.equalSlices(u8, "headerbody!", bytes[0..(try pair.server.read(id, &bytes)).data]);
    try expect.equal(Streams.Copied.end, try pair.server.read(id, &bytes));
    // The end alone.
    const empty = try pair.client.open(.unidirectional);
    try expect.equal(@as(usize, 0), try pair.client.writeParts(empty, &.{}, .end));
    try expect.equal(empty, (try pair.wait(.server, .opened)).opened);
    try expect.equal(Streams.Copied.end, try pair.server.read(empty, &bytes));
    // No more is taken than there is credit for, and the rest is written with the end.
    const long = try pair.client.open(.unidirectional);
    const half: [600]u8 = @splat(7);
    try expect.equal(@as(usize, 1000), try pair.client.writeParts(long, &.{ &half, &half }, .end));
    try expect.equal(Streams.Fate{ .sending = .open, .receiving = .none }, try pair.client.fate(long));
    try expect.equal(long, (try pair.wait(.server, .opened)).opened);
    var got: usize = 0;
    while (got < 1000) : (try pair.step()) got += switch (try pair.server.read(long, &bytes)) {
        .data => |count| count,
        else => 0,
    };
    try expect.equal(long, (try pair.wait(.client, .writable)).writable);
    try expect.equal(@as(usize, 200), try pair.client.writeParts(long, &.{half[400..]}, .end));
    try pair.pass(.literal("1s"));
    try expect.equal(@as(usize, 200), (try pair.server.read(long, &bytes)).data);
    try expect.equal(Streams.Copied.end, try pair.server.read(long, &bytes));
}

test "credit is told of without a write that was cut short, and goes back with a stream that is let go" {
    var pair: Pair = undefined;
    var setup: Pair.Setup = .{};
    setup.server.streams = .{ .window = 1000, .max_window = 1000, .connection_window = 1000, .max_connection_window = 1000 };
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.client.open(.unidirectional);
    const other = try pair.client.open(.unidirectional);
    const bytes: [1000]u8 = @splat(1);
    try expect.equal(bytes.len, try pair.client.write(id, &bytes));
    try pair.client.finishStream(id);
    try std.testing.expect(!try pair.client.isWritable(other));
    try pair.client.wantCredit(other);
    try expect.equal(id, (try pair.wait(.server, .opened)).opened);
    try pair.server.hold(id);
    var into: [2000]u8 = undefined;
    try pair.pass(.literal("100ms"));
    try std.testing.expect(try pair.server.isReadable(id));
    try expect.equal(Streams.Copied{ .data = 1000 }, try pair.server.takeInto(id, &into));
    try expect.equal(Streams.Copied.end, try pair.server.takeInto(id, &into));
    // Read to its end, and never given back.
    try pair.pass(.literal("1s"));
    try std.testing.expect(pair.heard(.client, .writable) == null);
    try pair.server.letGo(id, 0);
    try expect.equal(@as(u32, 0), pair.server.state.streams.by_id.count());
    try expect.equal(other, (try pair.wait(.client, .writable)).writable);
    try expect.equal(@as(usize, 1000), try pair.client.credit(other));
}

test "a new limit is told with each eighth of a window that was read, and before where the peer has little left" {
    const now: time.Instant = .epoch;
    var credit: Stream.Credit = .{ .limit = 64_000, .window = 64_000, .judged_at = now };
    credit.came = 8000;
    credit.released = 7999;
    try std.testing.expect(!credit.isWorthTelling());
    credit.released = 8000;
    try std.testing.expect(credit.isWorthTelling());
    credit = credit.renewed(1 << 20, now, .literal("40ms"));
    try expect.equal(@as(u62, 72_000), credit.limit);
    try std.testing.expect(!credit.isWorthTelling());
    // Half a window read in no time: the reader is faster than the window.
    credit.came = 32_000;
    credit.released = 32_000;
    try expect.equal(@as(u62, 32_000 + 128_000), credit.renewed(1 << 20, now, .literal("40ms")).limit);
    // Little is left, and as much is given: a packet's worth at least.
    credit.came = 71_000;
    credit.released = 9100;
    try std.testing.expect(!credit.isWorthTelling());
    credit.released = 9200;
    try std.testing.expect(credit.isWorthTelling());
    // Nothing is left.
    credit.came = 72_000;
    credit.released = 8001;
    try std.testing.expect(credit.isWorthTelling());
}

test "a reset is heard though data is unread, and a stop resets the other side" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    const first = try pair.client.open(.unidirectional);
    _ = try pair.client.write(first, "unread");
    _ = try pair.wait(.server, .readable);
    try pair.client.resetStream(first, 77);
    const told = (try pair.wait(.server, .reset)).reset;
    try expect.equal(first, told.stream);
    try expect.equal(@as(u62, 77), told.code);

    const second = try pair.client.open(.unidirectional);
    _ = try pair.client.write(second, "unwanted");
    _ = try pair.wait(.server, .readable);
    try pair.server.stopStream(second, 88);
    var into: [8]u8 = undefined;
    try expect.failure(error.StreamEnded, pair.server.read(second, &into));
    try expect.equal(@as(u62, 88), (try pair.wait(.client, .stopped)).stopped.code);
    try expect.failure(error.StreamEnded, pair.client.write(second, "more"));
    try pair.pass(.literal("1s"));
    try expect.equal(@as(u32, 0), pair.client.state.streams.by_id.count());
}

test "more streams than allowed wait for one to end" {
    var pair: Pair = undefined;
    var setup: Pair.Setup = .{};
    setup.server.streams = .{ .unidirectional = 2 };
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    const first = try pair.client.open(.unidirectional);
    _ = try pair.client.open(.unidirectional);
    try expect.failure(error.StreamLimitReached, pair.client.open(.unidirectional));
    try pair.client.finishStream(first);
    _ = try pair.wait(.server, .readable);
    var into: [8]u8 = undefined;
    try std.testing.expect(try pair.server.read(first, &into) == .end);
    try expect.equal(wire.Direction.unidirectional, (try pair.wait(.client, .more_streams)).more_streams);
    _ = try pair.client.open(.unidirectional);
}

test "datagrams arrive with the time they came, and each is reported once" {
    var pair: Pair = undefined;
    try pair.init(.{ .weather = .{ .lost = 20 } });
    defer pair.deinit();
    try pair.handshake();
    const many = 200;
    for (0..many) |i| {
        try pair.client.sendDatagram(pair.now, &.{@intCast(i)}, .{ .report = i });
        try pair.pass(.literal("5ms"));
    }
    try pair.pass(.literal("5s"));
    var arrived: [many]bool = @splat(false);
    while (pair.server.readDatagram()) |datagram| arrived[datagram.bytes[0]] = true;
    var reports: [many + 1]Datagrams.Report = undefined;
    try expect.equal(@as(usize, many), pair.client.readReports(&reports));
    var told: [many]bool = @splat(false);
    for (reports[0..many]) |report| {
        try std.testing.expect(!told[@intCast(report.number)]);
        told[@intCast(report.number)] = true;
        // One said to be received was. One said to be lost can still have come: only its ACK was lost.
        if (report.outcome == .received) try std.testing.expect(arrived[@intCast(report.number)]);
        try std.testing.expect(report.sent != null);
    }
}

test "a datagram has the time its caller says it came, though the connection was asked something later" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    try pair.pass(.literal("1s"));
    try pair.client.sendDatagram(pair.now, "tick", .{});
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    const outgoing = pair.client.send(pair.now, &buffer).?;
    const came = pair.now;
    pair.server.expire(came.saturatingAdd(.literal("8ms")));
    pair.server.receive(came, 0, &Pair.homes.get(.client), .none, outgoing.bytes);
    try expect.equal(came, pair.server.readDatagram().?.at);
}

test "each datagram with a number is told of, at the connection's end if not before" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    try pair.client.sendDatagram(pair.now, "on its way", .{ .report = 1 });
    try pair.pump();
    try pair.client.sendDatagram(pair.now, "waits", .{ .report = 2 });
    pair.client.close(pair.now, 0, "");
    var reports: [3]Datagrams.Report = undefined;
    try expect.equal(@as(usize, 2), pair.client.readReports(&reports));
    try expect.equal(@as(u64, 2), reports[0].number);
    try expect.equal(.dropped, reports[0].outcome);
    try expect.equal(@as(u64, 1), reports[1].number);
    try expect.equal(.lost, reports[1].outcome);
    // The peer still hears of the end, and nothing is told twice.
    try std.testing.expect((try pair.wait(.server, .closed)).closed == .peer);
    try pair.pass(.literal("5s"));
    try expect.equal(@as(usize, 0), pair.client.readReports(&reports));
}

/// A line, and what a game sends over it beside a download.
const Match = struct { rate: f64, delay: time.Span, size: usize };

/// Plays 300 ticks at 60 Hz. Returns in how many of them, once the download has filled the line, the tick's datagram did
/// not leave at once.
fn heldTicks(match: Match) !usize {
    var pair: Pair = undefined;
    try pair.init(.{ .weather = .{ .rate = match.rate, .delay = match.delay } });
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.server.open(.unidirectional);
    var sender: Sender = .{ .role = .server, .id = id, .size = 20_000_000 };
    var receiver: Receiver = .{ .role = .client, .id = id };
    var held: usize = 0;
    var came: usize = 0;
    for (0..300) |tick| {
        const until = pair.now.saturatingAdd(.literal("16667us"));
        const bytes: [200]u8 = @splat(7);
        try pair.server.sendDatagram(pair.now, bytes[0..match.size], .{ .urgency = .high });
        try pair.pump();
        if (tick >= 30 and pair.server.state.datagrams.isWaiting()) held += 1;
        while (pair.now.compare(until) == .lt) {
            try sender.go(&pair);
            try pair.pass(.literal("1ms"));
            try receiver.go(&pair);
        }
        while (pair.client.readDatagram()) |_| came += 1;
    }
    // The download did fill the line: of the five seconds more than two and a half are its.
    try std.testing.expect(@as(f64, @floatFromInt(receiver.got)) > 2.5 * match.rate);
    try std.testing.expect(came > 240);
    return held;
}

test "a small datagram each tick never waits behind a download, on lines slow and fast" {
    for ([_]f64{ 125_000, 1_250_000 }) |rate| {
        for ([_]time.Span{ .literal("2500us"), .literal("10ms"), .literal("25ms") }) |delay| {
            for ([_]usize{ 100, 200 }) |size| {
                errdefer std.debug.print("at {d} bytes a second, {f} one way, {d} bytes\n", .{ rate, delay, size });
                try expect.equal(@as(usize, 0), try heldTicks(.{ .rate = rate, .delay = delay, .size = size }));
            }
        }
    }
}

test "a full datagram goes in one packet, and an ACK that may wait does not take a second" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    // No number is left out, which would ask for an ACK at once.
    pair.client.state.recovery.spaces.getPtr(.application).skip_at = std.math.maxInt(u62);
    pair.client.ping();
    try pair.pass(.literal("1s"));
    // One small datagram came, whose ACK may wait 25 ms.
    try pair.client.sendDatagram(pair.now, "input", .{});
    try pair.pump();
    const landed = pair.now.saturatingAdd(.literal("20ms"));
    while (pair.now.compare(landed) == .lt) try pair.step();
    try std.testing.expect(pair.server.state.acks.get(.application).isWanted());
    const before = pair.datagrams.get(.server);
    const bytes: [Connection.max_datagram_size]u8 = @splat(1);
    try pair.server.sendDatagram(pair.now, bytes[0..pair.server.maxDatagram()], .{});
    try pair.pump();
    try expect.equal(before + 1, pair.datagrams.get(.server));
    try std.testing.expect(pair.server.state.acks.get(.application).isWanted());
    // A small one has room for both.
    try pair.server.sendDatagram(pair.now, "state", .{});
    try pair.pump();
    try expect.equal(before + 2, pair.datagrams.get(.server));
    try std.testing.expect(!pair.server.state.acks.get(.application).isWanted());
}

test "keys change while data flows, by either end's wish" {
    var pair: Pair = undefined;
    try pair.init(.{ .weather = .{ .lost = 5, .jitter = .literal("15ms") } });
    defer pair.deinit();
    try pair.handshake();
    for ([_]Role{ .client, .server, .client }) |role| {
        const before = pair.end(role).state.keyring.phase;
        pair.end(role).updateKeys();
        try transfer(&pair, .client, 50_000);
        try pair.pass(.literal("3s"));
        try transfer(&pair, .server, 50_000);
        try std.testing.expect(pair.end(role).state.keyring.phase != before);
        try expect.equal(pair.client.state.keyring.phase, pair.server.state.keyring.phase);
        try pair.pass(.literal("3s"));
    }
}

test "a close is heard with its code and words, and both ends are over after a while" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    pair.client.close(pair.now, 42, "enough");
    try std.testing.expect((try pair.wait(.client, .closed)).closed.here.application == 42);
    try expect.equal(@as(u62, 42), (try pair.wait(.server, .closed)).closed.peer.application);
    try expect.equalSlices(u8, "enough", pair.server.closeReason());
    try expect.failure(error.ConnectionClosed, pair.server.open(.bidirectional));
    try pair.pass(.literal("5s"));
    try std.testing.expect(pair.client.isOver() and pair.server.isOver());
    try std.testing.expect(pair.client.deadline() == null);
}

test "a finish waits until the peer has everything" {
    var pair: Pair = undefined;
    try pair.init(.{ .weather = .{ .lost = 10 } });
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.client.open(.unidirectional);
    var sender: Sender = .{ .role = .client, .id = id, .size = 100_000 };
    try sender.go(&pair);
    try std.testing.expect(sender.is_finished);
    pair.client.finish(pair.now, 0, "", .literal("30s"));
    try expect.failure(error.ConnectionClosed, pair.client.open(.unidirectional));
    const ending = (try pair.wait(.client, .closed)).closed;
    try std.testing.expect(ending == .here);
    var receiver: Receiver = .{ .role = .server, .id = id };
    try receiver.go(&pair);
    try std.testing.expect(receiver.is_over);
    try expect.equal(@as(u64, 100_000), receiver.got);
}

test "a finish the peer never answers ends at its time" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    pair.is_cut = true;
    const id = try pair.client.open(.unidirectional);
    _ = try pair.client.write(id, "lost");
    try pair.client.finishStream(id);
    const began = pair.now;
    pair.client.finish(pair.now, 0, "", .literal("2s"));
    try std.testing.expect((try pair.wait(.client, .closed)).closed == .unfinished);
    try expect.equal(began.saturatingAdd(.literal("2s")), pair.now);
}

test "a silent connection ends at its idle time, and keep-alive prevents that" {
    var pair: Pair = undefined;
    var setup: Pair.Setup = .{};
    setup.client.idle = .literal("10s");
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    // The shorter of the two counts at both ends.
    try pair.pass(.literal("11s"));
    try std.testing.expect(pair.heard(.client, .closed).?.closed == .idle);
    try std.testing.expect(pair.heard(.server, .closed).?.closed == .idle);

    var other: Pair = undefined;
    setup.client.keep_alive = .literal("4s");
    try other.init(setup);
    defer other.deinit();
    try other.handshake();
    try other.pass(.literal("60s"));
    try std.testing.expect(other.client.state.lifetime.isAlive() and other.server.state.lifetime.isAlive());
}

test "a connection that is kept for its streams lives while one is open both ways, and its idle time longer" {
    var pair: Pair = undefined;
    var setup: Pair.Setup = .{};
    setup.client.idle = .literal("10s");
    setup.client.keep_alive = .literal("4s");
    setup.client.keep_alive_for = .streams;
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    // One way, as a protocol keeps some for good.
    const control = try pair.client.open(.unidirectional);
    _ = try pair.client.write(control, "settings");
    const question = try pair.client.open(.bidirectional);
    _ = try pair.client.writeParts(question, &.{"how long?"}, .end);
    // The answer takes its time.
    try pair.pass(.literal("60s"));
    try std.testing.expect(pair.client.state.lifetime.isAlive() and pair.server.state.lifetime.isAlive());
    _ = try pair.server.writeParts(question, &.{"a minute"}, .end);
    var bytes: [32]u8 = undefined;
    try expect.equal(Streams.Copied{ .data = 9 }, try pair.server.read(question, &bytes));
    try expect.equal(Streams.Copied.end, try pair.server.read(question, &bytes));
    try pair.pass(.literal("1s"));
    try expect.equal(Streams.Copied{ .data = 8 }, try pair.client.read(question, &bytes));
    try expect.equal(Streams.Copied.end, try pair.client.read(question, &bytes));
    while (pair.client.next()) |_| {}
    try expect.equal(@as(u32, 0), pair.client.state.streams.two_way);
    try pair.pass(.literal("8s"));
    try std.testing.expect(pair.client.state.lifetime.isAlive());
    try pair.pass(.literal("3s"));
    try std.testing.expect(pair.heard(.client, .closed).?.closed == .idle);
}

test "a Retry is followed once, and its token comes back" {
    var pair: Pair = undefined;
    const retry_id = Pair.id("retry id");
    try pair.init(.{ .retry = retry_id });
    defer pair.deinit();
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    try std.testing.expect(pair.client.send(pair.now, &buffer) != null);
    // The first hello never reaches this server: another part of it answers with a Retry.
    var answer: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&answer);
    const header: wire.packet.RetryHeader = .{ .destination = Pair.client_id, .source = retry_id, .token = "come again" };
    try header.write(&w);
    const tag = try cloak.tls.quic.retry.tag(.v1, Pair.original.slice(), w.buffered());
    try w.writeAll(&tag);
    const len = w.end;
    // One whose tag is not right is dropped.
    var forged: [answer.len]u8 = undefined;
    @memcpy(forged[0..len], answer[0..len]);
    forged[len - 1] ^= 1;
    pair.bring(.client, forged[0..len]);
    try std.testing.expect(pair.client.state.retry == null);
    pair.bring(.client, answer[0..len]);
    try std.testing.expect(pair.client.state.retry != null);
    // Somebody is there.
    pair.client.noRoute(pair.now);
    const again = pair.client.send(pair.now, &buffer).?;
    var packets: wire.packet.Packets = .init(again.bytes, .literal(0));
    const first = (try packets.next()).?.sealed;
    try expect.equalSlices(u8, "come again", first.token);
    try std.testing.expect(first.destination.eql(&retry_id));
    try pair.carry(.client, &again);
    try pair.handshake();
    try transfer(&pair, .client, 10_000);
}

test "a client that hears that there is no way to its server is over, and none that ever heard of it" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    try std.testing.expect(pair.client.send(pair.now, &buffer) != null);
    pair.client.noRoute(pair.now);
    try std.testing.expect(pair.heard(.client, .closed).?.closed == .no_route);
    try std.testing.expect(pair.client.isOver() and pair.client.send(pair.now, &buffer) == null);

    var other: Pair = undefined;
    try other.init(.{});
    defer other.deinit();
    // A server's is never one that nobody was heard on.
    other.server.noRoute(other.now);
    // The first of the server's packets is enough: the handshake is not done.
    while (other.client.state.peer_source == null) try other.step();
    try std.testing.expect(!other.client.isConfirmed());
    other.client.noRoute(other.now);
    try other.handshake();
    other.client.noRoute(other.now);
    other.server.noRoute(other.now);
    try transfer(&other, .client, 10_000);
}

test "a server that does not speak the version ends the attempt" {
    var pair: Pair = undefined;
    var client = Pair.settings(1);
    client.versions = try .init(&.{.v1});
    try pair.init(.{ .client = client });
    defer pair.deinit();
    var buffer: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    const offer = [_]wire.Version{@fromBackingInt(@as(u32, 0x6b33_43cf))};
    const negotiation: wire.invariant.Offer = .{ .destination = Pair.client_id.slice(), .source = Pair.original.slice(), .versions = &offer };
    try negotiation.write(&w);
    pair.bring(.client, w.buffered());
    try std.testing.expect(pair.heard(.client, .closed).?.closed == .no_common_version);
    try std.testing.expect(pair.client.isOver());
}

test "what a connection says of its speed" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.client.open(.unidirectional);
    const bytes: [50_000]u8 = @splat(1);
    try expect.equal(bytes.len, try pair.client.write(id, &bytes));
    const before = pair.client.sending();
    try expect.equal(@as(u64, bytes.len), before.queued);
    try std.testing.expect(before.queue_time.isPositive() and before.rate > 0);
    try pair.pass(.literal("2s"));
    const after = pair.client.sending();
    try expect.equal(@as(u64, 0), after.queued);
    try expect.equal(@as(u64, 0), after.in_flight);
    try std.testing.expect(after.window >= before.window);
    try expect.equal(@as(time.Span, .literal("40ms")), after.least);
}

test "only what is the peer's and new is heard of" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    try pair.pass(.literal("1s"));
    const before = pair.client.heardAt();
    try std.testing.expect(time.between(before, pair.now).compare(.literal("500ms")) == .gt);
    try pair.server.sendDatagram(pair.now, "here", .{});
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    const sent = pair.server.send(pair.now, &buffer).?.bytes;
    var copies: [2][Connection.max_datagram_size]u8 = undefined;
    for (&copies) |*copy| @memcpy(copy[0..sent.len], sent);
    // A stranger's, to the same id.
    var foreign = buffer;
    foreign[sent.len - 1] ^= 1;
    pair.bring(.client, foreign[0..sent.len]);
    try expect.equal(before, pair.client.heardAt());
    pair.bring(.client, copies[0][0..sent.len]);
    const heard_at = pair.now;
    try expect.equal(heard_at, pair.client.heardAt());
    pair.now = pair.now.saturatingAdd(.literal("10ms"));
    pair.bring(.client, copies[1][0..sent.len]);
    try expect.equal(heard_at, pair.client.heardAt());
}

test "a stream of the peer's is put before others by its id, though it was let go of, and it is said which there is" {
    var pair: Pair = undefined;
    var server = Pair.settings(2);
    server.streams.bidirectional = 4;
    // 1 MB/s: 200 kB of each stream take a while.
    try pair.init(.{ .server = server, .weather = .{ .rate = 1_000_000 } });
    defer pair.deinit();
    try pair.handshake();
    var ids: [2]wire.StreamId = undefined;
    for (&ids) |*id| {
        id.* = try pair.client.open(.bidirectional);
        try expect.equal(@as(usize, 1), try pair.client.write(id.*, "x"));
        try pair.client.finishStream(id.*);
    }
    const third: wire.StreamId = .init(.client, .bidirectional, 2);
    const fifth: wire.StreamId = .init(.client, .bidirectional, 4);
    try expect.equal(.to_come, try pair.server.prioritizeTheirs(ids[0], .highest, false));
    try expect.equal(.to_come, pair.server.which(ids[0]));
    try expect.equal(.there, pair.client.which(ids[0]));
    try expect.equal(.to_come, pair.client.which(third));
    try expect.equal(.not_allowed, pair.client.which(fifth));
    try pair.pass(.literal("100ms"));
    const zeros: [100_000]u8 = @splat(0);
    for (ids) |id| {
        try expect.equal(zeros.len, try pair.server.write(id, &zeros));
        try pair.server.finishStream(id);
        try pair.server.letGo(id, 0);
    }
    try expect.failure(error.UnknownStream, pair.server.prioritize(ids[1], .highest, false));
    try expect.equal(.there, try pair.server.prioritizeTheirs(ids[1], .highest, false));
    try expect.equal(.to_come, try pair.server.prioritizeTheirs(third, .highest, false));
    try expect.equal(.not_allowed, try pair.server.prioritizeTheirs(fifth, .highest, false));
    for ([_]wire.StreamId{ ids[1], third, fifth }, [_]Connection.Which{ .there, .to_come, .not_allowed }) |id, answer| {
        try expect.equal(answer, pair.server.which(id));
    }
    var got: [2]usize = .{ 0, 0 };
    while (got[1] < zeros.len) {
        try pair.step();
        for (ids, &got) |id, *many| {
            var chunk: [4096]u8 = undefined;
            while (true) switch (try pair.client.read(id, &chunk)) {
                .data => |count| many.* += count,
                else => break,
            };
        }
    }
    try std.testing.expect(got[0] < zeros.len / 10);
    try pair.pass(.literal("1s"));
    for (ids) |id| try expect.equal(.over, try pair.server.prioritizeTheirs(id, .low, true));
    pair.server.close(pair.now, 0, "");
    try expect.failure(error.ConnectionClosed, pair.server.prioritizeTheirs(third, .highest, false));
    try expect.equal(.over, pair.server.which(ids[0]));
}

test "a stream let go before its end arrived is forgotten once it has, and nothing is told of it" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.client.open(.unidirectional);
    try pair.client.hold(id);
    _ = try pair.client.write(id, "the last of it");
    try pair.client.finishStream(id);
    try pair.client.letGo(id, 0);
    try pair.pass(.literal("1s"));
    while (pair.client.next()) |event| try std.testing.expect(event != .finished);
    try expect.failure(error.UnknownStream, pair.client.fate(id));
    // What was finished still went.
    const opened = (try pair.wait(.server, .opened)).opened;
    var bytes: [32]u8 = undefined;
    try expect.equalSlices(u8, "the last of it", bytes[0..(try pair.server.read(opened, &bytes)).data]);
    try expect.equal(Streams.Copied.end, try pair.server.read(opened, &bytes));
}

test "a stream is whole once its end came, though that came alone and nobody read what is before it" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.client.open(.unidirectional);
    _ = try pair.client.write(id, "all of it");
    const opened = (try pair.wait(.server, .opened)).opened;
    try pair.server.hold(opened);
    _ = try pair.wait(.server, .readable);
    try expect.equal(Streams.Fate{ .sending = .none, .receiving = .open }, try pair.server.fate(opened));
    try pair.client.finishStream(id);
    // Whoever holds the bytes back is told.
    try expect.equal(opened, (try pair.wait(.server, .readable)).readable);
    try expect.equal(Streams.Fate{ .sending = .none, .receiving = .whole }, try pair.server.fate(opened));
    var bytes: [32]u8 = undefined;
    try expect.equalSlices(u8, "all of it", bytes[0..(try pair.server.read(opened, &bytes)).data]);
    try expect.equal(Streams.Copied.end, try pair.server.read(opened, &bytes));
    // To stop what was read to its end changes nothing.
    try pair.server.stopStream(opened, 3);
    try expect.equal(Streams.Fate{ .sending = .none, .receiving = .whole }, try pair.server.fate(opened));
}

test "a stream that is held stays until it is let go, and counts until then" {
    var pair: Pair = undefined;
    var server = Pair.settings(2);
    server.streams.bidirectional = 1;
    try pair.init(.{ .server = server });
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.client.open(.bidirectional);
    try pair.client.hold(id);
    _ = try pair.client.write(id, "to be given up");
    const opened = (try pair.wait(.server, .opened)).opened;
    try pair.server.hold(opened);
    try pair.client.resetStream(id, 7);
    try expect.equal(@as(u62, 7), (try pair.wait(.server, .reset)).reset.code);
    // The event was heard, and the code can still be asked for.
    var bytes: [8]u8 = undefined;
    try expect.equal(@as(u62, 7), (try pair.server.read(opened, &bytes)).reset);
    try pair.server.finishStream(opened);
    try pair.pass(.literal("1s"));
    try expect.equal(Streams.Fate{ .sending = .delivered, .receiving = .{ .reset = 7 } }, try pair.server.fate(opened));
    try expect.equal(Streams.Copied.end, try pair.client.read(id, &bytes));
    try expect.failure(error.StreamLimitReached, pair.client.open(.bidirectional));
    try pair.server.letGo(opened, 0);
    try expect.failure(error.UnknownStream, pair.server.letGo(opened, 0));
    try pair.pass(.literal("1s"));
    _ = try pair.client.open(.bidirectional);
    // One that was not ended is given up both ways.
    try pair.client.letGo(id, 0);
    const other = try pair.client.open(.unidirectional);
    try pair.client.hold(other);
    _ = try pair.client.write(other, "never finished");
    try pair.client.letGo(other, 9);
    try expect.equal(@as(u62, 9), (try pair.wait(.server, .reset)).reset.code);
}
