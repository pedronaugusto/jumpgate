//! What a peer that breaks the rules, or a stranger, can do to a connection: nothing past its bounds.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const Builder = @import("Builder.zig");
const Connection = @import("Connection.zig");
const Datagrams = @import("Datagrams.zig");
const Fault = @import("Fault.zig");
const PeerIds = @import("PeerIds.zig");
const Pair = @import("../testing/Pair.zig");
const Streams = @import("Streams.zig");
const time = @import("time.zig");
const StreamId = wire.StreamId;

const gpa = std.testing.allocator;

fn idOf(byte: u8) wire.ConnectionId {
    return wire.ConnectionId.init(&@as([8]u8, @splat(byte))) catch |err| switch (err) {
        error.ConnectionIdTooLong => @panic("eight bytes are not too many"),
    };
}

/// Has a connected client send these frames, and checks what the server makes of them.
fn expectRefused(frames: []const wire.Frame, fault: Fault.PeerError, code: wire.Code) !void {
    var pair: Pair = undefined;
    var setup: Pair.Setup = .{};
    setup.server.streams = .{ .bidirectional = 4, .unidirectional = 4, .window = 1000, .connection_window = 1500 };
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    try pair.say(.client, frames);
    try pair.expectFault(.server, fault, code);
}

test "each fault of a peer closes the connection with its code" {
    const theirs: StreamId = .init(.client, .bidirectional, 0);
    const one_way: StreamId = .init(.client, .unidirectional, 0);
    const ours: StreamId = .init(.server, .unidirectional, 0);
    const long: [900]u8 = @splat(0);
    try expectRefused(&.{.{ .stream = .{ .stream = .init(.client, .bidirectional, 4), .data = "a" } }}, error.StreamLimitExceeded, .stream_limit_error);
    try expectRefused(&.{.{ .max_stream_data = .{ .stream = .init(.server, .bidirectional, 0), .maximum = 9 } }}, error.StreamNotOpened, .stream_state_error);
    try expectRefused(&.{.{ .stream = .{ .stream = ours, .data = "a" } }}, error.WrongDirection, .stream_state_error);
    try expectRefused(&.{.{ .stop_sending = .{ .stream = one_way, .code = 0 } }}, error.WrongDirection, .stream_state_error);
    // Past the stream's window, and with two streams past the connection's.
    try expectRefused(&.{.{ .stream = .{ .stream = theirs, .offset = 1000, .data = "a" } }}, error.WindowExceeded, .flow_control_error);
    try expectRefused(&.{
        .{ .stream = .{ .stream = theirs, .offset = 899, .data = "a" } },
        .{ .stream = .{ .stream = one_way, .data = &long } },
    }, error.WindowExceeded, .flow_control_error);
    try expectRefused(&.{
        .{ .stream = .{ .stream = theirs, .data = "abc", .fin = true } },
        .{ .stream = .{ .stream = theirs, .offset = 3, .data = "d" } },
    }, error.FinalSizeChanged, .final_size_error);
    try expectRefused(&.{
        .{ .stream = .{ .stream = theirs, .data = "abc" } },
        .{ .reset_stream = .{ .stream = theirs, .code = 0, .final_size = 2 } },
    }, error.FinalSizeChanged, .final_size_error);
    try expectRefused(&.{.{ .retire_connection_id = 0 }}, error.UnknownConnectionId, .protocol_violation);
    try expectRefused(&.{.{ .crypto = .{ .offset = 70_000, .data = "a" } }}, error.CryptoBufferExceeded, .crypto_buffer_exceeded);
    try expectRefused(&.{.handshake_done}, error.ServerOnlyFrame, .protocol_violation);
    try expectRefused(&.{.{ .new_token = "for the next time" }}, error.ServerOnlyFrame, .protocol_violation);
}

test "an ACK of a packet that never went closes the connection, and so does one of a number left out" {
    for ([_]bool{ false, true }) |is_skipped| {
        var pair: Pair = undefined;
        try pair.init(.{});
        defer pair.deinit();
        try pair.handshake();
        const space = pair.server.state.recovery.spaces.getPtr(.application);
        while (is_skipped and space.skipped == null) {
            pair.server.ping();
            try pair.pass(.literal("100ms"));
        }
        const number: wire.PacketNumber = .fromInt(if (is_skipped) space.skipped.? else space.next + 5);
        var payload: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&payload);
        const report: wire.ack.Report = .{ .scaled_delay = 0, .ranges = &.{.{ .smallest = number, .largest = number }} };
        try report.write(&w);
        try pair.forge(.client, .application, w.buffered());
        try pair.expectFault(.server, error.AcknowledgedUnsent, .protocol_violation);
    }
}

test "a flood of connection ids is refused" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    var frames: [PeerIds.max_ids]wire.Frame = undefined;
    for (&frames, 1..) |*frame, sequence| {
        frame.* = .{ .new_connection_id = .{ .sequence = @intCast(sequence), .retire_prior_to = 0, .connection_id = idOf(@intCast(sequence)), .reset_token = .{ .bytes = @splat(1) } } };
    }
    try pair.say(.client, &frames);
    try pair.expectFault(.server, error.TooManyConnectionIds, .connection_id_limit_error);
}

test "each path challenge is answered, and a flood of them in one packet no more than eight times" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    try pair.pass(.literal("1s"));
    const before = pair.datagrams.get(.server);
    const challenges = &pair.server.state.path.challenges;
    // Three packets came before anything was sent.
    for (1..4) |i| try pair.say(.client, &.{.{ .path_challenge = @splat(@intCast(i)) }});
    try expect.equal(@as(usize, 3), challenges.len());
    try expect.equalSlices(u8, &@as([8]u8, @splat(1)), &pair.server.state.path.toAnswer().?);
    const bytes = pair.bytes.get(.server);
    try pair.pump();
    try expect.equal(@as(usize, 0), challenges.len());
    // One datagram has them all, and is a full one.
    try expect.equal(before + 1, pair.datagrams.get(.server));
    try expect.equal(bytes + wire.packet.min_initial_datagram, pair.bytes.get(.server));
    var frames: [100]wire.Frame = undefined;
    for (&frames, 0..) |*frame, i| frame.* = .{ .path_challenge = @splat(@intCast(i)) };
    try pair.say(.client, &frames);
    try expect.equal(@as(usize, 8), challenges.len());
    for (0..10) |_| try pair.say(.client, &frames);
    try expect.equal(@as(usize, 32), challenges.len());
}

test "after a reset nothing else is said of the stream, though it was held back" {
    var pair: Pair = undefined;
    var setup: Pair.Setup = .{};
    setup.server.streams.window = 1000;
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.client.open(.unidirectional);
    const bytes: [2000]u8 = @splat(1);
    try expect.equal(@as(usize, 1000), try pair.client.write(id, &bytes));
    try pair.client.resetStream(id, 7);
    var space: [200]u8 = undefined;
    var builder: Builder = .init(&space);
    pair.client.state.streams.writeControl(&builder, pair.now, .literal("40ms"));
    var frames: wire.Frames = .init(space[0..builder.used], .{ .in = .one_rtt, .receiver = .server });
    try expect.equal(@as(u62, 7), (try frames.next()).?.reset_stream.code);
    try std.testing.expect(try frames.next() == null);
}

test "a limit that was lost goes again as it was, and the window grows by reading alone" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    const id = try pair.client.open(.unidirectional);
    _ = try pair.client.write(id, "a");
    _ = try pair.wait(.server, .opened);
    const streams = &pair.server.state.streams;
    const receiving = &streams.by_id.get(id).?.receiving.?;
    const window = receiving.credit.window;
    const shared = streams.inflow.credit.window;
    const limits = [2]u62{ receiving.credit.limit, streams.inflow.credit.limit };
    for (0..5) |_| {
        streams.maxStreamDataLost(id);
        streams.maxDataLost();
        try pair.pump();
    }
    try expect.equal(window, receiving.credit.window);
    try expect.equal(shared, streams.inflow.credit.window);
    try expect.equalSlices(u62, &limits, &.{ receiving.credit.limit, streams.inflow.credit.limit });
}

test "a stranger's first datagram has a server keep little" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    var payload: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&payload);
    const frame: wire.Frame = .{ .crypto = .{ .offset = 20_000, .data = "x" } };
    try frame.write(&w);
    try pair.forge(.client, .initial, w.buffered());
    try pair.expectFault(.server, error.CryptoBufferExceeded, .crypto_buffer_exceeded);
}

test "a client's first id has eight bytes at least" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    var client: Connection = undefined;
    try expect.failure(error.InvalidOptions, client.init(gpa, pair.now, .{ .client = .{
        .tls = .{ .identity = .none, .verify = .{ .raw_key = .{ .pins = &pair.server_pins } }, .alpn = &.{"test"} },
        .settings = Pair.settings(1),
        .address = Pair.homes.get(.server),
        .destination = Pair.id("seven!!"),
        .local_id = Pair.client_id,
    } }));
}

test "handshake data where none belongs, and messages QUIC forbids, have the codes of RFC 9001" {
    const Case = struct { message: []const u8, fault: Fault.PeerError, code: wire.Code };
    const cases = [_]Case{
        // A CertificateRequest: no context, no extensions.
        .{ .message = "\x0d\x00\x00\x03\x00\x00\x00", .fault = error.HandshakeMessageForbidden, .code = .protocol_violation },
        // A NewSessionTicket that would take one byte of early data.
        .{
            .message = "\x04\x00\x00\x17\x00\x00\x0e\x10\x00\x00\x00\x00\x01\x00\x00\x01\xaa\x00\x08\x00\x2a\x00\x04\x00\x00\x00\x01",
            .fault = error.HandshakeMessageForbidden,
            .code = .protocol_violation,
        },
        // A TLS KeyUpdate has the code of its alert (§6).
        .{ .message = "\x18\x00\x00\x01\x00", .fault = error.HandshakeFailed, .code = .fromAlert(10) },
    };
    for (cases) |case| {
        var pair: Pair = undefined;
        try pair.init(.{});
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("1s"));
        const read = pair.client.state.handshaking.levels.getPtrConst(.application).in.read;
        // In two frames, so that no message is judged by its first bytes alone.
        try pair.say(.server, &.{.{ .crypto = .{ .offset = read, .data = case.message[0..2] } }});
        try std.testing.expect(pair.client.state.lifetime.isAlive());
        try pair.say(.server, &.{.{ .crypto = .{ .offset = read + 2, .data = case.message[2..] } }});
        try pair.expectFault(.client, case.fault, case.code);
        try expect.equal(case.code.alert(), pair.client.alertSent());
        // What was agreed is still known, the texts too.
        try expect.equalSlices(u8, "test", pair.client.info().?.alpn);
        try expect.equal(@as(?u16, 0), pair.client.info().?.pin);
    }
    // One byte more than the client's hello, at the level that ended with it.
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    while (!pair.server.state.keyring.canWrite(.handshake)) try pair.step();
    var payload: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&payload);
    const frame: wire.Frame = .{ .crypto = .{ .offset = pair.server.state.handshaking.levels.getPtrConst(.initial).in.read, .data = "x" } };
    try frame.write(&w);
    try pair.forge(.client, .initial, w.buffered());
    try pair.expectFault(.server, error.HandshakeDataMisplaced, .protocol_violation);
}

test "the id of a server's other address is the second, and is given up with those below a third" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    // As if the server had said it in its parameters.
    const state = &pair.client.state;
    state.agreed = null;
    state.handshaking.peer.?.preferred_address = .{ .connection_id = idOf(1), .reset_token = .{ .bytes = @splat(1) } };
    try state.drive();
    const ids = &state.ids;
    try pair.say(.server, &.{.{ .new_connection_id = .{ .sequence = 2, .retire_prior_to = 2, .connection_id = idOf(2), .reset_token = .{ .bytes = @splat(2) } } }});
    try std.testing.expect(pair.client.peerId().eql(&idOf(2)));
    var retired: [2]u62 = undefined;
    for (&retired) |*sequence| {
        sequence.* = @backingInt(ids.toRetire().?);
        ids.retireSent();
    }
    try std.testing.expect(retired[0] + retired[1] == 1);
    try std.testing.expect(ids.toRetire() == null);
}

test "a server sends no more than three times what came until the address is proven" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    // The hello arrives, and nothing the server says does.
    try pair.pump();
    const hello = pair.bytes.get(.client);
    try pair.step();
    pair.loseAll();
    pair.is_cut = true;
    // The client's probes are lost too.
    try pair.pass(.literal("8s"));
    try std.testing.expect(pair.bytes.get(.server) > 0);
    try std.testing.expect(pair.bytes.get(.server) <= 3 * hello);
}

test "a hello in a small datagram is not answered" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    // A PING and PADDING with the right keys, in a datagram of less than 1200 bytes.
    const header: wire.packet.Header = .{ .initial = .{ .destination = Pair.original, .source = Pair.client_id } };
    const draft: wire.packet.Draft = try .begin(&buffer, &header, .{ .value = 0, .len = .one });
    draft.room()[0] = 0x01;
    const finished = try draft.finish(1, 1100);
    try pair.client.state.keyring.seal(&finished, .fromInt(0));
    pair.bring(.server, finished.bytes);
    try std.testing.expect(pair.server.state.peer_source == null);
    try std.testing.expect(pair.server.send(pair.now, &buffer) == null);
}

test "streams opened and reset without end leave no memory behind" {
    var pair: Pair = undefined;
    var counted: std.testing.FailingAllocator = .init(gpa, .{});
    try pair.init(.{ .gpa = counted.allocator() });
    defer pair.deinit();
    try pair.handshake();
    var most: usize = 0;
    var index: u60 = 0;
    for (0..2000) |turn| {
        // The peer keeps to the limit, which moves on as streams end.
        var frames: [50]wire.Frame = undefined;
        for (&frames) |*frame| {
            frame.* = .{ .reset_stream = .{ .stream = .init(.client, .unidirectional, index), .code = 1, .final_size = 0 } };
            index += 1;
        }
        try pair.say(.client, &frames);
        while (pair.server.next()) |_| {}
        try pair.pass(.literal("1ms"));
        try std.testing.expect(pair.server.state.lifetime.isAlive());
        try expect.equal(@as(u32, 0), pair.server.state.streams.by_id.count());
        if (turn == 100) most = counted.allocated_bytes - counted.freed_bytes;
    }
    try std.testing.expect(counted.allocated_bytes - counted.freed_bytes <= 2 * most);
}

const memory_window = 64 * 1024;

fn fromClient(index: usize) StreamId {
    return .init(.client, .bidirectional, @intCast(index)); // safe: a test's few streams
}

/// Checks what the streams count for their memory against what each has, and that against its bound.
fn expectBounded(streams: *const Streams) !void {
    var both: [2]usize = @splat(0);
    var most: [2]usize = @splat(Streams.spare_memory);
    var all = streams.by_id.valueIterator();
    while (all.next()) |stream| {
        const in = &stream.*.receiving.?.assembler;
        const out = &stream.*.sending.?.buffer;
        both[0] += in.memoryLen();
        both[1] += out.memoryLen();
        most[0] += @max(2048, 4 * @as(usize, @intCast(in.reach().len()))); // safe: in memory
        most[1] += @max(2048, 4 * @as(usize, @intCast(out.held()))); // safe: in memory
    }
    try expect.equalSlices(usize, &both, &.{ streams.inflow.memory, streams.outflow.memory });
    for (both, most) |memory, bound| try std.testing.expect(memory <= bound);
}

test "what streams hold is bounded by the connection's window and not by how many there are, whatever a peer sends" {
    const limits: Streams.Limits = .{ .window = memory_window, .max_window = memory_window, .connection_window = 4 * memory_window, .max_connection_window = 4 * memory_window };
    const now: time.Instant = .epoch;
    var streams: Streams = .init(.server, limits, now);
    defer streams.deinit(gpa);
    const bytes: [memory_window]u8 = @splat(7);
    // A few bytes each need little.
    for (0..100) |i| try std.testing.expect(try streams.onStream(gpa, now, &.{ .stream = fromClient(i), .data = bytes[0..10] }));
    try expect.equal(@as(usize, 100 * 256), streams.inflow.memory);
    // Each stream is filled and read down to one byte behind a gap, so the credit for the next one comes back.
    for (0..100) |i| {
        const id = fromClient(i);
        try std.testing.expect(try streams.onStream(gpa, now, &.{ .stream = id, .offset = 10, .data = bytes[0 .. memory_window - 12] }));
        try std.testing.expect(try streams.onStream(gpa, now, &.{ .stream = id, .offset = memory_window - 1, .data = "x" }));
        try expectBounded(&streams);
        var into: [memory_window]u8 = undefined;
        try expect.equal(Streams.Copied{ .data = memory_window - 2 }, try streams.read(gpa, id, &into));
        try expectBounded(&streams);
        var space: [1200]u8 = undefined;
        var builder: Builder = .init(&space);
        streams.writeControl(&builder, now, .literal("40ms"));
    }
    try std.testing.expect(streams.inflow.memory <= Streams.spare_memory + 100 * 2048);
    // The last byte of a window alone, on as many streams as the connection's window takes: twice that at most.
    const before = streams.inflow.memory;
    var many: usize = 0;
    while (streams.onStream(gpa, now, &.{ .stream = fromClient(many), .offset = 2 * memory_window - 3, .data = "x" })) |_| {
        many += 1;
    } else |err| try expect.equal(@as(anyerror, error.WindowExceeded), err);
    try std.testing.expect(many >= 3);
    try std.testing.expect(streams.inflow.memory <= before + 2 * 4 * memory_window);
    try expectBounded(&streams);
}

test "what is written holds no more memory than the bytes that are kept, though a peer keeps back an ACK for each stream" {
    const now: time.Instant = .epoch;
    var streams: Streams = .init(.client, .{ .send_buffer = 2 * memory_window }, now);
    defer streams.deinit(gpa);
    streams.allow(&.{
        .initial_max_data = 1 << 40,
        .initial_max_stream_data_bidi_remote = memory_window,
        .initial_max_streams_bidi = .literal(100),
    });
    const bytes: [memory_window]u8 = @splat(7);
    for (0..100) |_| {
        const id = try streams.open(gpa, now, .bidirectional);
        try expect.equal(bytes.len, try streams.write(gpa, id, &.{&bytes}, .more));
        try expectBounded(&streams);
        var from: u62 = 0;
        while (from < bytes.len) {
            var space: [1200]u8 = undefined;
            var builder: Builder = .init(&space);
            try std.testing.expect(streams.writeData(gpa, &builder, .normal));
            const sent = builder.records.constItems()[0].stream;
            from = sent.range.end;
            const known: u62 = @min(sent.range.end, bytes.len - 1);
            try streams.dataAcknowledged(gpa, .{ .id = id, .range = .{ .start = sent.range.start, .end = known }, .fin = false });
        }
        try expectBounded(&streams);
    }
    try std.testing.expect(streams.outflow.memory <= Streams.spare_memory + 100 * 2048);
}

test "a stream that is read as it comes asks for memory while it grows, and for none after" {
    const now: time.Instant = .epoch;
    var counting: shakedown.alloc.Counting = .init(gpa);
    const memory = counting.allocator();
    var streams: Streams = .init(.server, .{}, now);
    defer streams.deinit(memory);
    const bytes: [1100]u8 = @splat(7);
    var into: [32 * 1024]u8 = undefined;
    const id = fromClient(0);
    var at: u62 = 0;
    var warm: u64 = 0;
    for (0..200) |round| {
        // A batch of datagrams, then its reader.
        for (0..16) |_| {
            try std.testing.expect(try streams.onStream(memory, now, &.{ .stream = id, .offset = at, .data = &bytes }));
            at += bytes.len;
        }
        try expect.equal(Streams.Copied{ .data = 16 * bytes.len }, try streams.read(memory, id, &into));
        var space: [1200]u8 = undefined;
        var builder: Builder = .init(&space);
        streams.writeControl(&builder, now, .literal("40ms"));
        if (round == 0) warm = counting.allocations;
        try expect.equal(warm, counting.allocations);
    }
}

/// Whether an ACK of the server's tells of the client's packet `number`.
fn isAcknowledged(pair: *const Pair, number: wire.PacketNumber) bool {
    for (pair.server.state.acks.getPtrConst(.application).ranges.constItems()) |range| {
        if (number.order(range.smallest) != .lt and number.order(range.largest) != .gt) return true;
    }
    return false;
}

/// Has the client send fifty bytes of a stream, each `stride` after the one before, in one packet. Returns whether that is
/// acknowledged.
fn sayCrumbs(pair: *Pair, id: StreamId, first: u62, stride: u62) !bool {
    var frames: [50]wire.Frame = undefined;
    for (&frames, 0..) |*frame, i| frame.* = .{ .stream = .{ .stream = id, .offset = first + stride * @as(u62, @intCast(i)), .data = "x" } };
    const number = pair.client.state.recovery.number(.application).?;
    try pair.say(.client, &frames);
    return isAcknowledged(pair, number);
}

test "a packet with a piece of a stream too many is not acknowledged, and what comes again is read whole" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    const id: StreamId = .init(.client, .unidirectional, 0);
    // Every other byte of 2200: 1100 pieces, of which 1024 are kept. The twenty-first packet has the first too many.
    for (0..22) |i| try expect.equal(i < 20, try sayCrumbs(&pair, id, @intCast(100 * i + 1), 2));
    try std.testing.expect(pair.server.state.lifetime.isAlive());
    // What the client has no ACK of goes again, the oldest first.
    for (0..44) |i| try std.testing.expect(try sayCrumbs(&pair, id, @intCast(50 * i), 1));
    var bytes: [2200]u8 = undefined;
    var got: usize = 0;
    while (got < bytes.len) {
        const read = try pair.server.read(id, bytes[got..]);
        if (read != .data) return error.NothingToRead;
        got += read.data;
    }
    try std.testing.expect(std.mem.allEqual(u8, &bytes, 'x'));
    try std.testing.expect(pair.server.state.lifetime.isAlive());
}

test "a packet there was no room for acts once, though it comes twice, and its data is taken from another" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    const id: StreamId = .init(.client, .unidirectional, 0);
    // Every other byte: all the 1024 pieces there may be.
    for (0..21) |i| try expect.equal(i < 20, try sayCrumbs(&pair, id, @intCast(100 * i + 1), 2));
    const last: wire.Frame = .{ .stream = .{ .stream = id, .offset = 2301, .data = "x" } };
    const number = pair.client.state.recovery.number(.application).?;
    try pair.sayTwice(.client, &.{ .{ .datagram = .{ .data = "once" } }, last });
    try std.testing.expect(!isAcknowledged(&pair, number));
    try expect.equalSlices(u8, "once", pair.server.readDatagram().?.bytes);
    try std.testing.expect(pair.server.readDatagram() == null);
    // The bytes at the front take in two pieces, and there is room for the last.
    const next = pair.client.state.recovery.number(.application).?;
    try pair.say(.client, &.{ .{ .stream = .{ .stream = id, .offset = 0, .data = "xxxx" } }, last });
    try std.testing.expect(isAcknowledged(&pair, next));
    try std.testing.expect(!isAcknowledged(&pair, number));
    try std.testing.expect(pair.server.state.lifetime.isAlive());
}

test "a stateless reset ends the connection, and any other token does not" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    var datagram: [40]u8 = @splat(0x41);
    @memcpy(datagram[24..], &@as([16]u8, @splat(0x78)));
    pair.bring(.client, &datagram);
    try std.testing.expect(pair.client.state.lifetime.isAlive());
    datagram = @splat(0x41);
    @memcpy(datagram[24..], &Pair.reset_token.bytes);
    pair.bring(.client, &datagram);
    try std.testing.expect(pair.heard(.client, .closed).?.closed == .reset);
    // Nothing is said to that.
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    try std.testing.expect(pair.client.send(pair.now, &buffer) == null);
}

test "packets that cannot be read are counted, and nothing else comes of them" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    var cut = [_]u8{0x40}; // a short header without its id
    var plain: [40]u8 = @splat(0x01); // the bit every packet has set is 0
    var later: [1200]u8 = @splat(0x02); // so after a packet that was dropped
    @memcpy(later[0..stray.len], stray);
    pair.bring(.client, &cut);
    pair.bring(.client, &plain);
    try expect.equal(@as(u64, 2), pair.client.unreadable());
    pair.bring(.client, &later);
    try expect.equal(@as(u64, 3), pair.client.unreadable());
    // An empty datagram has no packet in it.
    pair.bring(.client, &.{});
    try expect.equal(@as(u64, 3), pair.client.unreadable());
    try std.testing.expect(pair.client.state.lifetime.isAlive());
}

/// A Handshake packet to "client" from nobody, 20 bytes long after its length.
const stray = "\xe0\x00\x00\x00\x01\x06client\x00\x14" ++ @as([20]u8, @splat(0));

test "parameters that name other ids than the packets did are refused" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    // As if a stranger between them had changed where the first packet went.
    pair.client.state.original = idOf(9);
    const ending = (try pair.wait(.client, .closed)).closed;
    try std.testing.expect(ending.fault == error.ConnectionIdMismatch);
    try expect.equal(wire.Code.transport_parameter_error, (try pair.wait(.server, .closed)).closed.peer.transport.code);
}

test "what a stranger sends changes nothing, before the handshake and after" {
    const Case = struct {
        fn run(_: void, case: *shakedown.Case) !void {
            const s = case.source;
            var pair: Pair = undefined;
            try pair.init(.{});
            defer pair.deinit();
            if (shakedown.gen.boolean(s)) try pair.handshake();
            for (0..20) |_| {
                var storage: [1300]u8 = undefined;
                const bytes = storage[0..shakedown.gen.intRange(s, usize, 0, storage.len)];
                _ = shakedown.gen.bytesInto(s, bytes);
                // Headers that get past the first look.
                if (bytes.len > 30 and shakedown.gen.boolean(s)) {
                    bytes[0] = 0xc0 | (bytes[0] & 0x3f);
                    @memcpy(bytes[1..5], &[_]u8{ 0, 0, 0, 1 });
                    bytes[5] = 8;
                    @memcpy(bytes[6..14], Pair.original.slice());
                }
                const role: wire.Role = if (shakedown.gen.boolean(s)) .client else .server;
                pair.bring(role, bytes);
                try std.testing.expect(pair.end(role).state.lifetime.isAlive());
            }
            try pair.handshake();
        }
    };
    try shakedown.check(gpa, {}, Case.run, .{});
}

test "a datagram that is cut or changed on its way does no harm" {
    const Case = struct {
        fn run(_: void, case: *shakedown.Case) !void {
            const s = case.source;
            var pair: Pair = undefined;
            try pair.init(.{ .seed = shakedown.gen.int(s, u64) });
            defer pair.deinit();
            for (0..12) |_| {
                try pair.pump();
                if (pair.flights.items.len == 0) break;
                const flight = pair.flights.items[shakedown.gen.intRange(s, usize, 0, pair.flights.items.len - 1)];
                const copy = try gpa.dupe(u8, flight.bytes);
                defer gpa.free(copy);
                const cut = copy[0..shakedown.gen.intRange(s, usize, 0, copy.len)];
                if (cut.len > 0) cut[shakedown.gen.intRange(s, usize, 0, cut.len - 1)] ^= shakedown.gen.intRange(s, u8, 1, 255);
                pair.bring(flight.to, cut);
                try pair.step();
            }
            try pair.handshake();
        }
    };
    try shakedown.check(gpa, {}, Case.run, .{});
}

/// A connection's whole life, with memory that may run out at any point.
fn live(memory: std.mem.Allocator) !void {
    var pair: Pair = undefined;
    try pair.init(.{ .gpa = memory });
    defer pair.deinit();
    pair.handshake() catch |err| switch (err) {
        // It closed itself for want of memory: that is what is asked of it.
        error.ConnectionOver => return error.OutOfMemory,
        else => |other| return other,
    };
    const id = try pair.client.open(.bidirectional);
    const bytes: [3000]u8 = @splat(7);
    _ = try pair.client.write(id, &bytes);
    try pair.client.finishStream(id);
    try pair.client.sendDatagram(pair.now, "hello", .{ .report = 1, .replaces = 4 });
    try pair.server.sendDatagram(pair.now, "hello back", .{});
    try pair.pass(.literal("1s"));
    if (!pair.client.state.lifetime.isAlive() or !pair.server.state.lifetime.isAlive()) return error.OutOfMemory;
    var into: [4000]u8 = undefined;
    try expect.equal(@as(usize, 3000), (try pair.server.read(id, &into)).data);
    pair.client.close(pair.now, 0, "");
    try pair.pass(.literal("1s"));
}

test "memory may run out at each allocation: a call fails or the connection closes, and nothing is lost" {
    try std.testing.checkAllAllocationFailures(gpa, live, .{});
}

test "once warm, a tick of datagrams both ways takes no memory" {
    var pair: Pair = undefined;
    var counted: std.testing.FailingAllocator = .init(gpa, .{});
    try pair.init(.{ .gpa = counted.allocator() });
    defer pair.deinit();
    try pair.handshake();
    var before: usize = 0;
    for (0..300) |tick| {
        if (tick == 100) before = counted.allocations;
        try pair.client.sendDatagram(pair.now, &@as([200]u8, @splat(1)), .{ .report = tick });
        try pair.server.sendDatagram(pair.now, &@as([900]u8, @splat(2)), .{ .report = tick });
        try pair.pass(.literal("16ms"));
        for ([_]wire.Role{ .client, .server }) |role| {
            while (pair.end(role).next()) |_| {}
            while (pair.end(role).readDatagram()) |_| {}
            var reports: [16]Datagrams.Report = undefined;
            _ = pair.end(role).readReports(&reports);
        }
    }
    try expect.equal(before, counted.allocations);
}

test "two ends without a protocol in common part with the alert that says so" {
    var pair: Pair = undefined;
    try pair.init(.{ .client_protocols = &.{"another"} });
    defer pair.deinit();
    const ending = (try pair.wait(.server, .closed)).closed;
    try std.testing.expect(ending == .fault and ending.fault == error.HandshakeFailed);
    // `no_application_protocol`, in the codes RFC 9001 §8.1 has for alerts.
    try expect.equal(wire.Code.fromAlert(120), (try pair.wait(.client, .closed)).closed.peer.transport.code);
}

test "a hello without transport parameters is refused with the alert that says so" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.client.state.drive();
    // The client's own id stands in them, and before it the number of their extension, 0x39: it becomes one nobody knows.
    const out = &pair.client.state.handshaking.levels.getPtr(.initial).out;
    const range = out.pending().?;
    const hello = @constCast(out.peek(range, range.end - range.start));
    const own_id = std.mem.find(u8, hello, Pair.client_id.slice()).?;
    const at = std.mem.findLast(u8, hello[0..own_id], &.{ 0x00, 0x39 }).?;
    hello[at] = 0xfa;
    const ending = (try pair.wait(.server, .closed)).closed;
    try std.testing.expect(ending == .fault and ending.fault == error.HandshakeFailed);
    // `missing_extension` (RFC 9001 §8.2).
    try expect.equal(wire.Code.fromAlert(109), (try pair.wait(.client, .closed)).closed.peer.transport.code);
}

test "an end that has closed answers with no more than three times what comes" {
    for ([_]wire.Role{ .client, .server }) |role| for ([_]bool{ false, true }) |is_done| {
        var pair: Pair = undefined;
        try pair.init(.{});
        defer pair.deinit();
        if (is_done) try pair.handshake() else while (!pair.server.state.keyring.canWrite(.handshake)) try pair.step();
        const end = pair.end(role);
        end.close(pair.now, 7, &@as([128]u8, @splat('w')));
        var buffer: [Connection.max_datagram_size]u8 = undefined;
        // What it says by itself answers nobody.
        while (end.send(pair.now, &buffer)) |_| {}
        var came: usize = 0;
        var went: usize = 0;
        // Too short for a packet, and from the peer's address as far as anybody can tell.
        for (0..200) |_| {
            var small: [21]u8 = @splat(0x41);
            came += small.len;
            pair.bring(role, &small);
            while (end.send(pair.now, &buffer)) |answer| went += answer.bytes.len;
            try std.testing.expect(went <= 3 * came);
        }
        // The peer does hear of it, if its own packets come.
        try std.testing.expect(went > 0);
    };
}

test "a peer that missed the closing frame is told with its next packet, in the words where they fit" {
    for ([_]struct { usize, []const u8 }{ .{ 1, "" }, .{ 200, &@as([128]u8, @splat('w')) } }) |case| {
        const size, const words = case;
        var pair: Pair = undefined;
        try pair.init(.{});
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("1s"));
        pair.server.close(pair.now, 7, &@as([128]u8, @splat('w')));
        try pair.pump();
        pair.loseAll();
        try pair.client.sendDatagram(pair.now, @as([200]u8, @splat(1))[0..size], .{});
        const ending = (try pair.wait(.client, .closed)).closed;
        try expect.equal(@as(u62, 7), ending.peer.application);
        try expect.equalSlices(u8, words, pair.client.closeReason());
    }
}

test "an end whose peer has closed says nothing to what still comes" {
    for ([_]wire.Role{ .client, .server }) |role| {
        var pair: Pair = undefined;
        try pair.init(.{});
        defer pair.deinit();
        try pair.handshake();
        pair.end(role.peer()).close(pair.now, 7, "");
        _ = try pair.wait(role, .closed);
        var buffer: [Connection.max_datagram_size]u8 = undefined;
        for (0..40) |turn| {
            var late: [1200]u8 = @splat(0x41);
            pair.bring(role, late[0..if (turn % 2 == 0) 21 else 1200]);
            try expect.equal(@as(?Connection.Outgoing, null), pair.end(role).send(pair.now, &buffer));
        }
    }
}
