//! A trace by itself: its header, its events, what it does when its memory is full, and who writes it out.
const std = @import("std");
const aegis = @import("aegis");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const Log = @import("../testing/Log.zig");
const Trace = @import("Trace.zig");
const IpAddress = std.Io.net.IpAddress;

const gpa = std.testing.allocator;

const home: IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 50000 } };
/// What a trace begins at: 2027-01-15, eight in the morning.
const morning: std.Io.Timestamp = .fromNanoseconds(1_800_000_000 * std.time.ns_per_s);
const beginning: time.Instant = time.Instant.epoch.saturatingAdd(.literal("1h"));

/// A trace with the memory it needs, where it stays.
const Bench = struct {
    memory: [Trace.min_memory]u8,
    trace: Trace,
    wall: std.Io.Timestamp,

    fn init(bench: *Bench, options: Trace.Options) !void {
        bench.trace = try .init(&bench.memory, options);
        bench.wall = morning;
    }

    fn begin(bench: *Bench, role: wire.Role) !void {
        try std.testing.expect(bench.trace.claim(false));
        bench.trace.begin(&.{
            .role = role,
            .now = beginning,
            .wall = bench.wall,
            .versions = .default,
            .version = .v1,
            .original = &(try wire.ConnectionId.init(&.{ 0x83, 0x94, 0xc8 })),
            .local_id = &(try wire.ConnectionId.init(&.{ 0xab, 0x01 })),
            .remote = .{ .address = &home, .via = 0 },
        });
    }

    fn pass(bench: *Bench, span: time.Span) void {
        bench.trace.now = bench.trace.now.saturatingAdd(span);
    }

    /// Takes what there is, and holds it against the draft.
    fn read(bench: *Bench) !Log {
        var log: Log = try .of(&bench.trace);
        errdefer log.deinit();
        if (log.records.len > 0 and Log.at(log.records[0], "file_schema") != null) try log.check();
        return log;
    }

    /// Writes a 1-RTT packet of these frames as one that was sent.
    fn send(bench: *Bench, number: u62, payload: []const u8) !void {
        var bytes: [1500]u8 = @splat(0);
        @memcpy(bytes[11..][0..payload.len], payload);
        const finished: wire.packet.Finished = .{ .type = .one_rtt, .bytes = bytes[0 .. 11 + payload.len + 16], .number_at = 9, .payload_at = 11 };
        const header: wire.packet.Header = .{ .one_rtt = .{ .destination = try .init("8 bytes!"), .key_phase = 1 } };
        bench.trace.sent(.{ .finished = &finished, .header = &header, .number = .fromInt(number), .number_len = 2, .to = .{ .address = &home, .via = 0 } });
    }
};

test "the calendar's time is written to the millisecond, where RFC 3339 has a year for it" {
    const Case = struct { i96, ?[]const u8 };
    for ([_]Case{
        .{ morning.nanoseconds + 5_999_999, "2027-01-15T08:00:00.005Z" },
        .{ -1, "1969-12-31T23:59:59.999Z" },
        .{ -62_167_219_200 * std.time.ns_per_s, "0000-01-01T00:00:00Z" },
        .{ -62_167_219_200 * std.time.ns_per_s - 1, null },
        .{ 253_402_300_800 * std.time.ns_per_s - 1, "9999-12-31T23:59:59.999Z" },
        .{ 253_402_300_800 * std.time.ns_per_s, null },
    }) |case| {
        const wall, const expected = case;
        var bench: Bench = undefined;
        try bench.init(.{});
        bench.wall = .fromNanoseconds(wall);
        try bench.begin(.server);
        var log = try bench.read();
        defer log.deinit();
        const path = "trace.common_fields.reference_time.wall_clock_time";
        if (expected) |written| try Log.expectText(log.records[0], path, written) else try std.testing.expect(Log.at(log.records[0], path) == null);
    }
}

test "the header says what the file is, whose view it has and when it began" {
    var bench: Bench = undefined;
    try bench.init(.{ .title = "a \"fine\" day", .schemas = &.{"urn:example:game"} });
    try bench.begin(.server);
    var log = try bench.read();
    defer log.deinit();
    const header = log.records[0];
    try Log.expectText(header, "file_schema", "urn:ietf:params:qlog:file:sequential");
    try Log.expectText(header, "serialization_format", "application/qlog+json-seq");
    try Log.expectText(header, "title", "a \"fine\" day");
    try Log.expectText(header, "trace.vantage_point.type", "server");
    try Log.expectText(header, "trace.common_fields.group_id", "8394c8");
    try Log.expectText(header, "trace.common_fields.time_format", "relative_to_epoch");
    try Log.expectText(header, "trace.common_fields.reference_time.clock_type", "monotonic");
    try Log.expectText(header, "trace.common_fields.reference_time.epoch", "unknown");
    try Log.expectText(header, "trace.common_fields.reference_time.wall_clock_time", "2027-01-15T08:00:00Z");
    const schemas = Log.at(header, "trace.event_schemas").?.array.items;
    try expect.equal(@as(usize, 3), schemas.len);
    try expect.equalSlices(u8, "urn:ietf:params:qlog:events:quic-16", schemas[0].string);
    try expect.equalSlices(u8, "urn:ietf:params:qlog:events:loglevel", schemas[1].string);
    try expect.equalSlices(u8, "urn:example:game", schemas[2].string);
}

test "a trace begins with the connection, its first path and its version" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    try std.testing.expect(!bench.trace.claim(false) and !bench.trace.claim(true));
    var log = try bench.read();
    defer log.deinit();
    try Log.expectNone(log.records[0], "title");
    const started = try log.first("quic:connection_started");
    try Log.expectText(started, "remote.address_v4.ip", "192.0.2.1");
    try Log.expectNumber(started, "remote.address_v4.port", 50000);
    try expect.equalSlices(u8, "ab01", Log.at(started, "local.connection_ids").?.array.items[0].string);
    try Log.expectText(try log.first("quic:tuple_assigned"), "tuple_id", "");
    const versions = try log.first("quic:version_information");
    try Log.expectText(versions, "chosen_version.value", "00000001");
    try Log.expectText(versions, "chosen_version.name", "v1");
    const own = Log.at(versions, "client_versions").?.array.items;
    try expect.equal(@as(usize, 2), own.len);
    try Log.expectText(own[1], "value", "6b3343cf");
    try Log.expectText(own[1], "name", "v2");
    try Log.expectNone(versions, "server_versions");
}

test "a trace is claimed once, and one that is given back is as it was" {
    var bench: Bench = undefined;
    try bench.init(.{});
    for ([_]bool{ false, true }) |is_second| {
        try std.testing.expect(bench.trace.claim(is_second));
        try std.testing.expect(!bench.trace.claim(false) and !bench.trace.claim(true));
        bench.trace.giveBack();
    }
    try bench.begin(.client);
    bench.trace.pass();
    try std.testing.expect(!bench.trace.claim(false));
    try std.testing.expect(bench.trace.claim(true));
    bench.trace.giveBack();
    try std.testing.expect(!bench.trace.claim(false));
    bench.trace.giveUp();
    try std.testing.expect(!bench.trace.claim(false) and !bench.trace.claim(true));
}

/// How many of the traces a task is at.
const Round = enum(u32) { none = 0, _ };

/// Claims each of the traces that it can, as soon as the other task is at it too. Returns how many it got.
fn claimEach(traces: []Trace, own: *aegis.Atomic(Round), other: *const aegis.Atomic(Round)) usize {
    var got: usize = 0;
    for (traces, 1..) |*trace, round| {
        own.store(@fromBackingInt(@intCast(round)), .release); // safe: 500 traces
        while (@backingInt(other.load(.acquire)) < round) std.atomic.spinLoopHint();
        if (trace.claim(false)) got += 1;
    }
    return got;
}

test "of tasks that claim a trace at once, one has it" {
    const io = std.testing.io;
    var memory: [Trace.min_memory]u8 = undefined;
    const traces = try gpa.alloc(Trace, 500);
    defer gpa.free(traces);
    // Nothing is written into any of them.
    for (traces) |*trace| trace.* = try .init(&memory, .{});
    var rounds: [2]aegis.Atomic(Round) = .{ .init(.none), .init(.none) };
    var other = try io.concurrent(claimEach, .{ traces, &rounds[1], &rounds[0] });
    const got = claimEach(traces, &rounds[0], &rounds[1]);
    try expect.equal(traces.len, got + other.await(io));
}

test "an infinite number in an event of the program's is a string" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    const infinite = std.math.inf(f64);
    bench.trace.note("game:info", .{
        .best = infinite,
        .all = [_]f64{ -infinite, 1.5, infinite },
        .in = .{ .worst = -infinite, .text = "inf: \"inf\" \\", .none = std.math.nan(f64) },
        .last = infinite,
    });
    // It fits as it is, and not with the quotes.
    bench.trace.note("game:long", .{ .text = @as([Trace.max_record - 96]u8, @splat('a')), .all = @as([8]f64, @splat(infinite)) });
    bench.trace.note("game:tick", .{});
    var log = try bench.read();
    defer log.deinit();
    const told = try log.first("game:info");
    try Log.expectText(told, "best", "inf");
    const all = Log.at(told, "all").?.array.items;
    try expect.equalSlices(u8, "-inf", all[0].string);
    try expect.equal(@as(f64, 1.5), all[1].float);
    try expect.equalSlices(u8, "inf", all[2].string);
    try Log.expectText(told, "in.worst", "-inf");
    try Log.expectText(told, "in.text", "inf: \"inf\" \\");
    try Log.expectText(told, "in.none", "nan");
    try Log.expectText(told, "last", "inf");
    try expect.equal(@as(usize, 0), log.count("game:long"));
    try Log.expectNumber(try log.first("loglevel:warning"), "events_left_out", 1);
}

test "a trace refuses too little memory and names it cannot write" {
    var memory: [Trace.min_memory]u8 = undefined;
    try expect.failure(error.MemoryTooSmall, Trace.init(memory[1..], .{}));
    try expect.failure(error.InvalidOptions, Trace.init(&memory, .{ .title = "\xff" }));
    try expect.failure(error.InvalidOptions, Trace.init(&memory, .{ .schemas = &.{"\xff"} }));
    const long: [513]u8 = @splat('a');
    try expect.failure(error.InvalidOptions, Trace.init(&memory, .{ .title = &long }));
    try expect.failure(error.InvalidOptions, Trace.init(&memory, .{ .title = long[0..300], .schemas = &.{long[0..213]} }));
    const many: [9][]const u8 = @splat("urn:a");
    try expect.failure(error.InvalidOptions, Trace.init(&memory, .{ .schemas = &many }));

    // The longest there may be, and every byte of it escaped, still fits into the header.
    var bench: Bench = undefined;
    const escaped: [512]u8 = @splat(0x01);
    try bench.init(.{ .title = &escaped });
    try bench.begin(.client);
    var log = try bench.read();
    defer log.deinit();
    try Log.expectText(log.records[0], "title", &escaped);
}

test "an event's name is two words of the schema's kind with a colon between them" {
    for ([_][]const u8{ "game:tick", "a:b", "h3:frame_created", "v2x:one_2_three" }) |name| try std.testing.expect(Trace.isName(name));
    for ([_][]const u8{
        "",       "tick",     ":tick",   "game:",     "game:tick:tock", "Game:tick",
        "2d:hit", "game:_up", "game:a_", "game:a__b", "game:a b",       "game:a-b",
    }) |name| try std.testing.expect(!Trace.isName(name));
}

test "an event of the program's own stands among the connection's, at its moment" {
    var bench: Bench = undefined;
    try bench.init(.{ .schemas = &.{"urn:example:game"} });
    try bench.begin(.client);
    bench.pass(.literal("1500us"));
    bench.trace.note("game:tick", .{ .players = @as(u32, 3), .map = "a \"b\"\n", .winner = @as(?u32, null) });
    bench.trace.note("game:over", .{});
    var log = try bench.read();
    defer log.deinit();
    const record = log.records[log.records.len - 2];
    try Log.expectText(record, "name", "game:tick");
    try Log.expectNumber(record, "time", 1.5);
    try Log.expectNumber(record, "data.players", 3);
    try Log.expectText(record, "data.map", "a \"b\"\n");
    try Log.expectNone(record, "data.winner");
    try expect.equal(@as(usize, 1), log.count("game:over"));
}

test "where the memory is full whole events are left out, and the trace says how many" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    const many = 1000;
    for (0..many) |number| bench.trace.note("game:tick", .{ .number = number });
    const gone = bench.trace.left_out;
    try std.testing.expect(gone > 0 and gone < many);
    var before = try bench.read();
    defer before.deinit();
    try expect.equal(many - gone, before.count("game:tick"));
    try expect.equal(@as(usize, 0), before.count("loglevel:warning"));

    // The notice comes before the next event, where the others are missing.
    bench.trace.note("game:tick", .{ .number = many });
    var after = try bench.read();
    defer after.deinit();
    try expect.equal(@as(usize, 2), after.records.len);
    try Log.expectText(after.records[0], "name", "loglevel:warning");
    try Log.expectNumber(after.records[0], "data.events_left_out", @floatFromInt(gone));
    try Log.expectNumber(after.records[1], "data.number", many);
    try expect.equal(@as(u64, 0), bench.trace.left_out);
}

test "what is left out at the very end is told by whoever writes the trace out" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    while (bench.trace.left_out == 0) bench.trace.note("game:tick", .{});
    bench.trace.end();
    var log = try bench.read();
    defer log.deinit();
    const last = log.records[log.records.len - 1];
    try Log.expectText(last, "name", "loglevel:warning");
    // The tick, and the state the connection ended in.
    try Log.expectNumber(last, "data.events_left_out", 2);
}

test "an event that is longer than a record is counted, and those after it are written" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    const long: [Trace.max_record]u8 = @splat('a');
    bench.trace.note("game:tale", .{ .words = @as([]const u8, &long) });
    bench.trace.note("game:tick", .{});
    var log = try bench.read();
    defer log.deinit();
    try expect.equal(@as(usize, 0), log.count("game:tale"));
    try expect.equal(@as(usize, 1), log.count("game:tick"));
    try Log.expectNumber(try log.first("loglevel:warning"), "events_left_out", 1);
}

test "of a packet with more frames than a record holds the first are told, and the rest counted" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    const pings: [1200]u8 = @splat(0x01);
    try bench.send(7, &pings);
    var log = try bench.read();
    defer log.deinit();
    const sent = try log.first("quic:packet_sent");
    try Log.expectText(sent, "header.packet_type", "1RTT");
    try Log.expectNumber(sent, "header.packet_number", 7);
    try Log.expectTrue(sent, "header.key_phase_bit");
    try Log.expectNumber(sent, "raw.length", 11 + 1200 + 16);
    try Log.expectNumber(sent, "raw.payload_length", 1200);
    const told = Log.at(sent, "frames").?.array.items.len;
    try std.testing.expect(told > 20);
    try Log.expectNumber(sent, "frames_left_out", @floatFromInt(1200 - told));
}

test "a frame of an unknown type is the last that is told of its packet" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    // A PING, and a type of two bytes that no standard here has.
    try bench.send(0, &.{ 0x01, 0x52, 0x34, 0x01, 0x01 });
    var log = try bench.read();
    defer log.deinit();
    const told = Log.at(try log.first("quic:packet_sent"), "frames").?.array.items;
    try expect.equal(@as(usize, 2), told.len);
    try Log.expectText(told[0], "frame_type", "ping");
    try Log.expectText(told[1], "frame_type", "unknown");
    try Log.expectNumber(told[1], "frame_type_value", 0x1234);
}

test "a path has one name, and the oldest gives way where there are too many" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.server);
    var address = home;
    for (1..8) |port| {
        address.setPort(@intCast(port)); // safe: below 8
        for (0..2) |_| bench.trace.migrated(.migration_started, .{ .address = &address, .via = 0 });
    }
    // The same address by another way of this end's is another path.
    const far: IpAddress = try .parse("2001:db8::1", 443);
    bench.trace.migrated(.migration_complete, .{ .address = &far, .via = 1 });
    var log = try bench.read();
    defer log.deinit();
    // Each of nine once, and the first once more, as it is let go.
    try expect.equal(@as(usize, 10), log.count("quic:tuple_assigned"));
    var assigned = log.all("quic:tuple_assigned");
    try std.testing.expect(Log.at(assigned.next().?, "tuple_remote") != null);
    for (0..7) |_| _ = assigned.next();
    const gone = assigned.next().?;
    try Log.expectText(gone, "tuple_id", "");
    try Log.expectNone(gone, "tuple_remote");
    const new = assigned.next().?;
    try Log.expectText(new, "tuple_id", "8");
    try Log.expectText(new, "tuple_remote.address_v6.ip", "2001:db8:0:0:0:0:0:1");
    try Log.expectText(try log.with("quic:migration_state_updated", "new", "migration_complete"), "tuple", "8");
}

test "a state is told once, with the one before it, and none comes back" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    for ([_]Trace.State{ .attempted, .attempted, .handshake_started, .attempted, .handshake_complete, .closing }) |state| bench.trace.enter(state);
    bench.trace.closed(.{ .initiator = .local, .application_code = 42, .reason = "enough", .trigger = .application });
    bench.trace.closed(.{ .trigger = .idle_timeout });
    bench.trace.end();
    bench.trace.end();
    var log = try bench.read();
    defer log.deinit();
    try expect.equal(@as(usize, 5), log.count("quic:connection_state_updated"));
    var states = log.all("quic:connection_state_updated");
    try Log.expectNone(states.next().?, "old");
    try Log.expectText(states.next().?, "old", "attempted");
    try expect.equal(@as(usize, 1), log.count("quic:connection_closed"));
    const closed = try log.first("quic:connection_closed");
    try Log.expectText(closed, "initiator", "local");
    try Log.expectText(closed, "application_error", "unknown");
    try Log.expectNumber(closed, "error_code", 42);
    try Log.expectText(closed, "reason", "enough");
    try Log.expectText(closed, "trigger", "application");
}

test "keys are told by whose they are, and discarded only where they were" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    bench.trace.initialKeys();
    bench.trace.keysSet(.sending, .@"0rtt_secret");
    bench.trace.keysDiscarded(.initial_secret);
    bench.trace.keysDiscarded(.initial_secret);
    bench.trace.keysDiscarded(.@"0rtt_secret");
    bench.trace.keysDiscarded(.handshake_secret);
    bench.trace.keysAdvanced(.local_update);
    bench.trace.oldKeysDiscarded();
    var log = try bench.read();
    defer log.deinit();
    for ([_][]const u8{ "client_initial_secret", "server_initial_secret", "client_0rtt_secret" }) |kind| {
        try Log.expectText(try log.with("quic:key_updated", "key_type", kind), "trigger", "tls");
        _ = try log.with("quic:key_discarded", "key_type", kind);
    }
    try expect.equal(@as(usize, 5), log.count("quic:key_updated"));
    try expect.equal(@as(usize, 4), log.count("quic:key_discarded"));
    const next = try log.with("quic:key_updated", "key_type", "server_1rtt_secret");
    try Log.expectNumber(next, "key_phase", 1);
    try Log.expectText(next, "trigger", "local_update");
    try Log.expectNumber(try log.with("quic:key_discarded", "key_type", "server_1rtt_secret"), "key_phase", 0);
}

test "a metric is told when it changed, and a congestion state too" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    bench.trace.measured(&.{ .congestion_window = 12_000, .bytes_in_flight = 0 });
    bench.trace.measured(&.{ .congestion_window = 12_000, .bytes_in_flight = 0 });
    bench.trace.measured(&.{ .congestion_window = 12_000, .bytes_in_flight = 1200, .latest_rtt = .of(25 * std.time.ns_per_ms) });
    for ([_][]const u8{ "slow_start", "slow_start", "congestion_avoidance" }) |name| bench.trace.congestionIs(name);
    var log = try bench.read();
    defer log.deinit();
    try expect.equal(@as(usize, 2), log.count("quic:recovery_metrics_updated"));
    var metrics = log.all("quic:recovery_metrics_updated");
    try Log.expectNumber(metrics.next().?, "congestion_window", 12_000);
    const changed = metrics.next().?;
    try Log.expectNone(changed, "congestion_window");
    try Log.expectNumber(changed, "bytes_in_flight", 1200);
    try Log.expectNumber(changed, "latest_rtt", 25);
    try expect.equal(@as(usize, 2), log.count("quic:congestion_state_updated"));
    const avoiding = try log.with("quic:congestion_state_updated", "new", "congestion_avoidance");
    try Log.expectText(avoiding, "old", "slow_start");
}

test "a packet up to the last early one was lost as 0-RTT" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    bench.trace.last_early = 3;
    bench.trace.lost(.application, 3, false, .time_threshold);
    bench.trace.lost(.application, 4, true, .reordering_threshold);
    var log = try bench.read();
    defer log.deinit();
    try Log.expectNumber(try log.with("quic:packet_lost", "header.packet_type", "0RTT"), "header.packet_number", 3);
    const probe = try log.with("quic:packet_lost", "header.packet_type", "1RTT");
    try Log.expectNumber(probe, "header.packet_number", 4);
    try Log.expectTrue(probe, "is_mtu_probe_packet");
    try Log.expectText(probe, "trigger", "reordering_threshold");
}

test "a writer that fails takes nothing from the trace, and the next one goes on" {
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    var little: [100]u8 = undefined;
    var full: std.Io.Writer = .fixed(&little);
    try expect.failure(error.WriteFailed, bench.trace.drain(&full));
    bench.trace.note("game:tick", .{});
    var log = try bench.read();
    defer log.deinit();
    try std.testing.expect(log.records.len > 1 and log.count("game:tick") == 1);
}

test "a trace that no connection took is over at once" {
    var bench: Bench = undefined;
    try bench.init(.{});
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try bench.trace.follow(std.testing.io, &out.writer, .literal("1h"));
    try expect.equal(@as(usize, 0), out.written().len);
}

test "a trace is followed until its connection lets go, and is whole then" {
    const io = std.testing.io;
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var following = try io.concurrent(Trace.follow, .{ &bench.trace, io, &out.writer, .literal("1ms") });
    errdefer following.cancel(io) catch |err| std.log.debug("{t}", .{err});
    const many = 5000;
    for (0..many) |number| {
        while (bench.trace.ring.room() < 512) try io.sleep(.fromMilliseconds(1), .awake);
        bench.trace.note("game:tick", .{ .number = number });
    }
    bench.trace.end();
    try following.await(io);
    var log: Log = try .read(out.written());
    defer log.deinit();
    try log.check();
    try expect.equal(@as(usize, many), log.count("game:tick"));
    var ticks = log.all("game:tick");
    for (0..many) |number| try Log.expectNumber(ticks.next().?, "number", @floatFromInt(number));
    try Log.expectText(try log.with("quic:connection_state_updated", "new", "closed"), "new", "closed");
}

test "a writer that fails ends the following at once, and a second call waits for the connection" {
    const io = std.testing.io;
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    var broken: std.Io.Writer = .failing;
    try expect.failure(error.WriteFailed, bench.trace.follow(io, &broken, .literal("1h")));
    // The connection has not noticed.
    for (0..1000) |_| bench.trace.note("game:tick", .{});
    try std.testing.expect(bench.trace.left_out > 0);
    var nowhere: std.Io.Writer.Discarding = .init(&.{});
    var following = try io.concurrent(Trace.follow, .{ &bench.trace, io, &nowhere.writer, .literal("1ms") });
    bench.trace.end();
    try following.await(io);
    try std.testing.expect(bench.trace.stage.load(.acquire) == .ended);
}

/// A writer that throws everything away, and says when it was first flushed.
const Flushed = struct {
    io: std.Io,
    is_flushed: std.Io.Event = .unset,
    writer: std.Io.Writer = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = &.{} },

    fn drain(_: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        return std.Io.Writer.countSplat(data, splat);
    }

    fn flush(writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const flushed: *Flushed = @fieldParentPtr("writer", writer);
        flushed.is_flushed.set(flushed.io);
    }
};

test "a trace is followed from one attempt to the next, and to its end where none comes" {
    const io = std.testing.io;
    for ([_]bool{ true, false }) |has_next| {
        var bench: Bench = undefined;
        try bench.init(.{});
        try bench.begin(.client);
        bench.trace.pass();
        var flushed: Flushed = .{ .io = io };
        var following = try io.concurrent(Trace.follow, .{ &bench.trace, io, &flushed.writer, .literal("1ms") });
        // It has seen the trace between the two.
        flushed.is_flushed.waitUncancelable(io);
        if (has_next) {
            try std.testing.expect(bench.trace.claim(true));
            bench.trace.giveBack();
        }
        bench.trace.giveUp();
        try following.await(io);
        try std.testing.expect(bench.trace.stage.load(.acquire) == .ended);
        try expect.equal(@as(usize, 0), bench.trace.ring.pending().len);
    }
}

/// A writer that waits for ever, and has only one error for whatever ends that, as a file's has.
const Stuck = struct {
    io: std.Io,
    is_waiting: std.Io.Event = .unset,
    writer: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },

    fn drain(writer: *std.Io.Writer, _: []const []const u8, _: usize) std.Io.Writer.Error!usize {
        const stuck: *Stuck = @fieldParentPtr("writer", writer);
        stuck.is_waiting.set(stuck.io);
        stuck.io.sleep(.fromSeconds(3600), .awake) catch return error.WriteFailed;
        return error.WriteFailed;
    }
};

test "a cancel that the writer took for itself ends the following too" {
    const io = std.testing.io;
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    var stuck: Stuck = .{ .io = io };
    var following = try io.concurrent(Trace.follow, .{ &bench.trace, io, &stuck.writer, .literal("1ms") });
    stuck.is_waiting.waitUncancelable(io);
    try expect.failure(error.WriteFailed, following.cancel(io));
}

test "following can be canceled" {
    const io = std.testing.io;
    var bench: Bench = undefined;
    try bench.init(.{});
    try bench.begin(.client);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var following = try io.concurrent(Trace.follow, .{ &bench.trace, io, &out.writer, .literal("1h") });
    try expect.failure(error.Canceled, following.cancel(io));
}
