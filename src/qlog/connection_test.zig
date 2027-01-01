//! What two whole connections write into their traces, over good networks and bad.
const std = @import("std");
const expect = @import("shakedown").expect;
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const PacketSize = @import("../connection/PacketSize.zig");
const Log = @import("../testing/Log.zig");
const Pair = @import("../testing/Pair.zig");
const Trace = @import("Trace.zig");
const IpAddress = std.Io.net.IpAddress;
const Role = wire.Role;

const gpa = std.testing.allocator;

/// Enough for all that a test's connection writes.
const plenty = 4 * 1024 * 1024;

/// A trace for each end.
const Told = struct {
    client: Trace,
    server: Trace,
    memory: []u8,

    fn init(told: *Told, room: usize) !void {
        told.memory = try gpa.alloc(u8, 2 * room);
        errdefer gpa.free(told.memory);
        told.client = try .init(told.memory[0..room], .{});
        told.server = try .init(told.memory[room..], .{});
    }

    fn deinit(told: *Told) void {
        gpa.free(told.memory);
        told.* = undefined;
    }

    fn setup(told: *Told, how: Pair.Setup) Pair.Setup {
        var made = how;
        made.client.qlog = &told.client;
        made.server.qlog = &told.server;
        return made;
    }

    /// What one end wrote, every event of it held against the draft. Nothing is left out.
    fn read(told: *Told, role: Role) !Log {
        var log: Log = try .of(if (role == .client) &told.client else &told.server);
        errdefer log.deinit();
        try log.check();
        try expect.equal(@as(usize, 0), log.count("loglevel:warning"));
        return log;
    }
};

/// A stream from one end to the other, read to its end.
fn transfer(pair: *Pair, from: Role, size: usize) !void {
    const id = try pair.end(from).open(.unidirectional);
    const bytes: [4096]u8 = @splat(7);
    var left = size;
    var is_finished = false;
    while (true) {
        while (left > 0) {
            const taken = try pair.end(from).write(id, bytes[0..@min(bytes.len, left)]);
            if (taken == 0) break;
            left -= taken;
        }
        if (left == 0 and !is_finished) {
            try pair.end(from).finishStream(id);
            is_finished = true;
        }
        try pair.step();
        if (try isRead(pair, from.peer(), id)) return;
    }
}

/// Reads what is there of a stream, and says whether that was the end of it.
fn isRead(pair: *Pair, role: Role, id: wire.StreamId) !bool {
    var into: [4096]u8 = undefined;
    while (true) {
        const read = pair.end(role).read(id, &into) catch |err| switch (err) {
            // Its first frame has not come.
            error.UnknownStream => return false,
            else => |other| return other,
        };
        switch (read) {
            .data => {},
            .empty => return false,
            .end => return true,
            .reset => return error.WasReset,
        }
    }
}

/// Both ends send a datagram in each of so many ticks at 60 Hz.
fn play(pair: *Pair, ticks: usize) !void {
    const payload: [100]u8 = @splat(7);
    for (0..ticks) |_| {
        for (std.enums.values(Role)) |role| try pair.end(role).sendDatagram(pair.now, &payload, .{});
        try pair.pass(.literal("16ms"));
        for (std.enums.values(Role)) |role| while (pair.end(role).readDatagram() != null) {};
    }
}

/// A connection from its first packet to its last, with something of everything.
fn live(pair: *Pair) !void {
    try pair.handshake();
    try transfer(pair, .client, 30_000);
    try transfer(pair, .server, 60_000);
    try play(pair, 30);
    pair.client.updateKeys();
    try play(pair, 300);
    pair.client.close(pair.now, 42, "enough");
    // The word of it may be lost, and come with what the server says next.
    _ = try pair.wait(.server, .closed);
    try pair.pass(.literal("5s"));
}

test "whatever the network does, both ends' traces are whole and as the draft has them" {
    for (1..5) |seed| {
        var told: Told = undefined;
        try told.init(plenty);
        defer told.deinit();
        var setup = told.setup(.{ .seed = seed, .gives_ids = true, .weather = .{ .lost = 5, .doubled = 5, .jitter = .literal("15ms") } });
        setup.client.packet_ceiling = PacketSize.most;
        setup.server.packet_ceiling = PacketSize.most;
        {
            var pair: Pair = undefined;
            try pair.init(setup);
            defer pair.deinit();
            try live(&pair);
        }
        for (std.enums.values(Role)) |role| {
            var log = try told.read(role);
            defer log.deinit();
            try Log.expectText(log.records[0], "trace.vantage_point.type", @tagName(role));
            for ([_][]const u8{
                "quic:connection_started", "quic:version_information", "quic:recovery_parameters_set", "quic:connection_closed",
            }) |name| try expect.equal(@as(usize, 1), log.count(name));
            try expect.equal(@as(usize, 2), log.count("quic:parameters_set"));
            for ([_][]const u8{
                "quic:packet_sent",          "quic:packet_received", "quic:packet_lost",   "quic:packet_dropped",
                "quic:stream_state_updated", "quic:key_updated",     "quic:key_discarded", "quic:recovery_metrics_updated",
            }) |name| try std.testing.expect(log.count(name) > 1);
        }
    }
}

test "a packet that is received is one that was sent, with its length and its frames" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        try pair.handshake();
        try transfer(&pair, .client, 20_000);
        try play(&pair, 10);
        // All of it lands.
        try pair.pass(.literal("3s"));
    }
    var client = try told.read(.client);
    defer client.deinit();
    var server = try told.read(.server);
    defer server.deinit();
    for ([_]*const Log{ &client, &server }, [_]*const Log{ &server, &client }) |here, there| {
        var received = there.all("quic:packet_received");
        var many: usize = 0;
        while (received.next()) |packet| : (many += 1) {
            const kind = Log.at(packet, "header.packet_type").?.string;
            const number = Log.at(packet, "header.packet_number").?.integer;
            var sent = here.all("quic:packet_sent");
            const original = while (sent.next()) |one| {
                if (Log.isText(Log.at(one, "header.packet_type"), kind) and Log.at(one, "header.packet_number").?.integer == number) break one;
            } else return error.NeverSent;
            for ([_][]const u8{ "raw.length", "raw.payload_length", "header.packet_number_length" }) |path| {
                try expect.equal(Log.at(original, path).?.integer, Log.at(packet, path).?.integer);
            }
            try expect.equalSlices(u8, Log.at(original, "header.dcid").?.string, Log.at(packet, "header.dcid").?.string);
            try expect.equal(Log.at(original, "frames").?.array.items.len, Log.at(packet, "frames").?.array.items.len);
        }
        try std.testing.expect(many > 10);
        // On a quiet line each is opened, or dropped with a word.
        try expect.equal(here.count("quic:packet_sent"), many + there.count("quic:packet_dropped"));
        try expect.equal(@as(usize, 0), here.count("quic:packet_lost"));
    }
}

fn expectStates(log: *const Log, expected: []const []const u8) !void {
    var states = log.all("quic:connection_state_updated");
    for (expected) |state| try Log.expectText(states.next() orelse return error.NoState, "new", state);
    try std.testing.expect(states.next() == null);
}

test "a connection's states, keys and end are told in their order" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        try live(&pair);
    }
    var client = try told.read(.client);
    defer client.deinit();
    var server = try told.read(.server);
    defer server.deinit();
    try expectStates(&client, &.{ "attempted", "handshake_started", "handshake_complete", "handshake_confirmed", "closing", "closed" });
    try expectStates(&server, &.{ "attempted", "handshake_started", "handshake_complete", "handshake_confirmed", "draining", "closed" });
    for ([_]*const Log{ &client, &server }, [_][]const u8{ "local", "remote" }) |log, side| {
        const closed = try log.first("quic:connection_closed");
        try Log.expectText(closed, "initiator", side);
        try Log.expectText(closed, "trigger", "application");
        try Log.expectNumber(closed, "error_code", 42);
        try Log.expectText(closed, "reason", "enough");
        for ([_][]const u8{
            "client_initial_secret",   "server_initial_secret", "client_handshake_secret",
            "server_handshake_secret", "client_1rtt_secret",    "server_1rtt_secret",
        }) |kind| {
            const set = try log.with("quic:key_updated", "key_type", kind);
            try Log.expectText(set, "trigger", "tls");
            _ = try log.with("quic:key_discarded", "key_type", kind);
        }
        const update = try log.with("quic:key_updated", "trigger", if (std.mem.eql(u8, side, "local")) "local_update" else "remote_update");
        try Log.expectNumber(update, "key_phase", 1);
    }
}

test "each end tells of its own parameters and of its peer's" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        var setup = told.setup(.{});
        setup.server.idle = .literal("12s");
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
    }
    var client = try told.read(.client);
    defer client.deinit();
    var server = try told.read(.server);
    defer server.deinit();
    for ([_]*const Log{ &client, &server }, [_][]const u8{ "remote", "local" }) |log, side| {
        const parameters = try log.with("quic:parameters_set", "initiator", side);
        try Log.expectText(parameters, "original_destination_connection_id", "8394c8f03e515708");
        try Log.expectText(parameters, "initial_source_connection_id", &std.fmt.bytesToHex("server!!", .lower));
        try Log.expectNumber(parameters, "max_idle_timeout", 12_000);
    }
    for ([_]*const Log{ &client, &server }, [_][]const u8{ "local", "remote" }) |log, side| {
        const parameters = try log.with("quic:parameters_set", "initiator", side);
        try Log.expectText(parameters, "initial_source_connection_id", &std.fmt.bytesToHex("client", .lower));
        try Log.expectNumber(parameters, "max_idle_timeout", 30_000);
        try Log.expectNone(parameters, "original_destination_connection_id");
    }
}

test "each side of a stream opens and closes once, at both ends" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        try pair.handshake();
        const id = try pair.client.open(.bidirectional);
        try expect.equal(@as(usize, 3), try pair.client.writeParts(id, &.{"ask"}, .end));
        while (!try isRead(&pair, .server, id)) try pair.step();
        try expect.equal(@as(usize, 6), try pair.server.writeParts(id, &.{"answer"}, .end));
        while (!try isRead(&pair, .client, id)) try pair.step();
        try pair.pass(.literal("3s"));
    }
    for (std.enums.values(Role), [_][]const u8{ "local", "remote" }) |role, opener| {
        var log = try told.read(role);
        defer log.deinit();
        try expect.equal(@as(usize, 4), log.count("quic:stream_state_updated"));
        for ([_][]const u8{ "sending", "receiving" }) |side| {
            var changes = log.all("quic:stream_state_updated");
            var many: usize = 0;
            while (changes.next()) |change| {
                if (!Log.isText(Log.at(change, "stream_side"), side)) continue;
                try Log.expectNumber(change, "stream_id", 0);
                try Log.expectText(change, "stream_type", "bidirectional");
                try Log.expectText(change, "old", if (many == 0) "idle" else "open");
                try Log.expectText(change, "new", if (many == 0) "open" else "closed");
                if (many == 0) try Log.expectText(change, "trigger", opener);
                many += 1;
            }
            try expect.equal(@as(usize, 2), many);
        }
    }
}

test "what gets lost is told by its number, and a probe as such" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        try pair.handshake();
        try play(&pair, 60);
        pair.is_cut = true;
        const id = try pair.client.open(.unidirectional);
        _ = try pair.client.write(id, "lost");
        try pair.pass(.literal("1s"));
        pair.is_cut = false;
        try play(&pair, 60);
        try pair.pass(.literal("3s"));
    }
    var client = try told.read(.client);
    defer client.deinit();
    var server = try told.read(.server);
    defer server.deinit();
    var lost = client.all("quic:packet_lost");
    var many: usize = 0;
    while (lost.next()) |packet| : (many += 1) {
        try Log.expectText(packet, "header.packet_type", "1RTT");
        const number = Log.at(packet, "header.packet_number").?.integer;
        var received = server.all("quic:packet_received");
        while (received.next()) |one| {
            const is_same = Log.isText(Log.at(one, "header.packet_type"), "1RTT") and Log.at(one, "header.packet_number").?.integer == number;
            try std.testing.expect(!is_same);
        }
    }
    try std.testing.expect(many > 0);
    _ = try client.with("quic:packet_sent", "trigger", "pto_probe");
    var is_backing_off = false;
    var metrics = client.all("quic:recovery_metrics_updated");
    while (metrics.next()) |change| {
        const count = Log.at(change, "pto_count") orelse continue;
        if (count.integer > 0) is_backing_off = true;
    }
    try std.testing.expect(is_backing_off);
}

test "recovery is told from a loss until something sent after it arrives" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        try pair.handshake();
        try play(&pair, 20);
        pair.is_cut = true;
        const id = try pair.client.open(.unidirectional);
        _ = try pair.client.write(id, "lost");
        // The next packet goes so late that its ACK tells of the loss, and no timer.
        try pair.pass(.literal("16ms"));
        pair.is_cut = false;
        try play(&pair, 20);
    }
    var log = try told.read(.client);
    defer log.deinit();
    var states = log.all("quic:congestion_state_updated");
    for ([_][]const u8{ "slow_start", "recovery", "congestion_avoidance" }) |name| {
        try Log.expectText(states.next() orelse return error.NoState, "new", name);
    }
    try std.testing.expect(states.next() == null);
}

test "what recovery goes by is told at the beginning, and then as it changes" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        try pair.handshake();
        try transfer(&pair, .server, 100_000);
    }
    var log = try told.read(.server);
    defer log.deinit();
    const set = try log.first("quic:recovery_parameters_set");
    try Log.expectNumber(set, "reordering_threshold", 3);
    try Log.expectNumber(set, "time_threshold", 1.125);
    try Log.expectNumber(set, "timer_granularity", 1);
    try Log.expectNumber(set, "initial_rtt", 333);
    try Log.expectText(set, "congestion_controller", "cubic");
    try Log.expectText(try log.first("quic:congestion_state_updated"), "new", "slow_start");
    const before = try log.first("quic:recovery_metrics_updated");
    try Log.expectNumber(before, "smoothed_rtt", 333);
    try Log.expectNone(before, "latest_rtt");
    try expect.equal(Log.at(set, "initial_congestion_window").?.integer, Log.at(before, "congestion_window").?.integer);
    // The network takes 20 ms each way, and has no jitter.
    var measured = log.all("quic:recovery_metrics_updated");
    const least = while (measured.next()) |change| {
        if (Log.at(change, "min_rtt")) |least| break least;
    } else return error.NeverMeasured;
    try std.testing.expect(least.float >= 40 and least.float < 41);
}

test "BBR is told by its name, its own numbers and the states of its draft" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var setup: Pair.Setup = .{};
        setup.server.controller = .bbr;
        var pair: Pair = undefined;
        try pair.init(told.setup(setup));
        defer pair.deinit();
        try pair.handshake();
        try transfer(&pair, .server, 100_000);
    }
    var log = try told.read(.server);
    defer log.deinit();
    const set = try log.first("quic:recovery_parameters_set");
    try Log.expectText(set, "congestion_controller", "bbr");
    const packet = Log.at(set, "max_datagram_size").?.integer;
    try expect.equal(4 * packet, Log.at(set, "minimum_congestion_window").?.integer);
    try Log.expectText(try log.first("quic:congestion_state_updated"), "new", "startup");
}

test "a path that carries more is asked by a packet that is told as such" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        var setup = told.setup(.{});
        setup.client.packet_ceiling = PacketSize.most;
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("5s"));
    }
    var log = try told.read(.client);
    defer log.deinit();
    var sent = log.all("quic:packet_sent");
    const probe = while (sent.next()) |packet| {
        if (Log.at(packet, "is_mtu_probe_packet") != null) break packet;
    } else return error.NoProbe;
    try Log.expectTrue(probe, "is_mtu_probe_packet");
    try Log.expectNumber(probe, "raw.length", PacketSize.most);
}

test "a packet nothing is done with is told of, with the reason and where it came from" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        try pair.handshake();
        try pair.sayTwice(.client, &.{.ping});
        // The right id, and the rest nobody sealed.
        var forged: [40]u8 = @splat(0x55);
        forged[1..][0..8].* = "server!!".*;
        pair.bring(.server, &forged);
        // No bit that says QUIC.
        var garbage: [40]u8 = @splat(0);
        pair.bring(.server, &garbage);
        var other = "\xc0\x1a\x2a\x3a\x4a\x08server!!\x06client and something".*;
        pair.bring(.server, &other);
    }
    var log = try told.read(.server);
    defer log.deinit();
    const copy = try log.with("quic:packet_dropped", "trigger", "duplicate");
    try Log.expectText(copy, "header.packet_type", "1RTT");
    try Log.expectText(copy, "details.remote.ip", "192.0.2.1");
    try Log.expectNumber(copy, "details.remote.port", 50_000);
    const forged = try log.with("quic:packet_dropped", "trigger", "decryption_failure");
    try Log.expectNumber(forged, "raw.length", 40);
    try Log.expectText(forged, "header.dcid", &std.fmt.bytesToHex("server!!", .lower));
    _ = try log.with("quic:packet_dropped", "trigger", "invalid");
    const unsupported = try log.with("quic:packet_dropped", "trigger", "unsupported");
    try Log.expectText(unsupported, "header.version.value", "1a2a3a4a");
    try Log.expectText(unsupported, "header.version.name", "reserved");
    try Log.expectText(unsupported, "header.scid", &std.fmt.bytesToHex("client", .lower));
}

test "a Retry is told with its token's length, and one that is forged as refused" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    const retry_id = Pair.id("retry id");
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{ .retry = retry_id }));
        defer pair.deinit();
        var buffer: [1500]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buffer);
        const header: wire.packet.RetryHeader = .{ .destination = Pair.client_id, .source = retry_id, .token = "come again" };
        try header.write(&w);
        const tag = try cloak.tls.quic.retry.tag(.v1, Pair.original.slice(), w.buffered());
        try w.writeAll(&tag);
        const answer = w.buffered();
        // The client's first packet never reaches this server: another part of it answers.
        try pair.pump();
        pair.loseAll();
        var copy: [1500]u8 = undefined;
        const forged = copy[0..answer.len];
        @memcpy(forged, answer);
        forged[forged.len - 1] ^= 1;
        pair.bring(.client, forged);
        pair.bring(.client, answer);
        try pair.handshake();
    }
    var log = try told.read(.client);
    defer log.deinit();
    const refused = try log.with("quic:packet_dropped", "trigger", "rejected");
    try Log.expectText(refused, "header.packet_type", "retry");
    const retry = try log.with("quic:packet_received", "header.packet_type", "retry");
    try Log.expectNumber(retry, "header.token.raw.length", 10);
    try Log.expectText(retry, "header.scid", &std.fmt.bytesToHex("retry id", .lower));
    const again = try log.with("quic:packet_sent", "header.dcid", &std.fmt.bytesToHex("retry id", .lower));
    try Log.expectNumber(again, "header.token.raw.length", 10);
    try std.testing.expect(std.mem.find(u8, log.bytes, "come again") == null);
    try std.testing.expect(std.mem.find(u8, log.bytes, &std.fmt.bytesToHex("come again", .lower)) == null);
}

test "versions a server names are told, and that none is common" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        var buffer: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buffer);
        const offer = [_]wire.Version{ @fromBackingInt(@as(u32, 0xff00_001d)), @fromBackingInt(@as(u32, 0x0a0a_0a0a)) };
        const negotiation: wire.invariant.Offer = .{ .destination = Pair.client_id.slice(), .source = Pair.original.slice(), .versions = &offer };
        try negotiation.write(&w);
        pair.bring(.client, w.buffered());
    }
    var log = try told.read(.client);
    defer log.deinit();
    const named = try log.with("quic:packet_received", "header.packet_type", "version_negotiation");
    const versions = Log.at(named, "supported_versions").?.array.items;
    try expect.equal(@as(usize, 2), versions.len);
    try Log.expectText(versions[0], "value", "ff00001d");
    try Log.expectNone(versions[0], "name");
    try Log.expectText(versions[1], "name", "reserved");
    try expect.equal(@as(usize, 2), log.count("quic:version_information"));
    try Log.expectText(try log.first("quic:connection_closed"), "trigger", "version_mismatch");
}

test "a connection that goes over to another version says so at both ends, and keeps the keys apart" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var setup: Pair.Setup = .{};
        setup.server.versions = try .init(&.{ .v2, .v1 });
        var pair: Pair = undefined;
        try pair.init(told.setup(setup));
        defer pair.deinit();
        try pair.handshake();
        try expect.equal(wire.SpokenVersion.v2, pair.client.version());
    }
    for ([_]Role{ .client, .server }) |role| {
        errdefer std.debug.print("{t}\n", .{role});
        var log = try told.read(role);
        defer log.deinit();
        var versions = log.all("quic:version_information");
        try Log.expectText(versions.next().?, "chosen_version.name", "v1");
        try Log.expectText(versions.next().?, "chosen_version.name", "v2");
        try std.testing.expect(versions.next() == null);
        _ = try log.with("quic:packet_sent", "header.version.name", "v2");
        // What the server says in its parameters is the version the connection goes on in.
        var is_told = false;
        var all = log.all("quic:parameters_set");
        while (all.next()) |set| {
            const is_servers = Log.isText(Log.at(set, "initiator"), if (role == .server) "local" else "remote");
            if (is_servers and Log.isText(Log.at(set, "version_information.chosen_version.name"), "v2")) is_told = true;
        }
        try std.testing.expect(is_told);
    }
}

test "an attempt that a server's list ended leaves its trace to the next one, and to no other" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        var buffer: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buffer);
        const negotiation: wire.invariant.Offer = .{ .destination = Pair.client_id.slice(), .source = Pair.original.slice(), .versions = &.{.v2} };
        try negotiation.write(&w);
        pair.bring(.client, w.buffered());
        try std.testing.expect(told.client.stage.load(.acquire) == .between);
    }
    var fresh: Pair = undefined;
    try expect.failure(error.InvalidOptions, fresh.init(.{ .client = told.setup(.{}).client }));
    {
        var setup: Pair.Setup = .{ .after_negotiation = .v2 };
        setup.client.qlog = &told.client;
        setup.server.versions = try .init(&.{.v2});
        var second: Pair = undefined;
        try second.init(setup);
        defer second.deinit();
        try second.handshake();
    }
    var log = try told.read(.client);
    defer log.deinit();
    try expect.equal(@as(usize, 1), log.count("quic:connection_started"));
    try expect.equal(@as(usize, 3), log.count("quic:version_information"));
    _ = try log.with("quic:connection_state_updated", "new", "handshake_complete");
}

test "a client at another address is another path, from the first datagram to its proof" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    const elsewhere: IpAddress = .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 61_000 } };
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        try pair.handshake();
        try play(&pair, 10);
        pair.addresses.set(.client, elsewhere);
        try play(&pair, 60);
        try std.testing.expect(pair.server.peerAddress().eql(&elsewhere));
    }
    var log = try told.read(.server);
    defer log.deinit();
    const assigned = try log.with("quic:tuple_assigned", "tuple_remote.address_v4.ip", "198.51.100.7");
    try Log.expectText(assigned, "tuple_id", "1");
    try Log.expectNumber(assigned, "tuple_remote.address_v4.port", 61_000);
    var changes = log.all("quic:migration_state_updated");
    for ([_][]const u8{ "migration_started", "migration_complete" }) |state| {
        const change = changes.next() orelse return error.NoState;
        try Log.expectText(change, "new", state);
        try Log.expectText(change, "tuple", "1");
    }
    try std.testing.expect(changes.next() == null);
    _ = try log.with("quic:packet_received", "tuple", "1");
    _ = try log.with("quic:packet_sent", "tuple", "1");
    // What came by the first path has no name.
    try Log.expectNone(try log.first("quic:packet_received"), "tuple");
}

/// What both ends keep from one connection to the next. The guard takes nothing in its first seconds, so it is a minute old.
const Kept = struct {
    cache: cloak.tls.SessionCache,
    tickets: cloak.tls.TicketKeys,
    guard: cloak.tls.quic.ReplayGuard,

    fn init(kept: *Kept) !void {
        kept.cache = try .init(gpa, .{});
        errdefer kept.cache.deinit();
        kept.tickets = try .init(gpa, .{});
        errdefer kept.tickets.deinit();
        try kept.tickets.rotate(&@as([32]u8, @splat(1)), at(-60));
        kept.guard = try .init(gpa, .{}, &@as([32]u8, @splat(1)), at(-60));
    }

    fn deinit(kept: *Kept) void {
        kept.guard.deinit();
        kept.tickets.deinit();
        kept.cache.deinit();
        kept.* = undefined;
    }

    fn setup(kept: *Kept, seconds: i64) Pair.Setup {
        var made: Pair.Setup = .{ .cache = &kept.cache, .tickets = &kept.tickets, .is_early = true };
        made.early = .{ .guard = &kept.guard, .takes_unproven = true };
        made.client.wall = at(seconds);
        made.server.wall = at(seconds);
        return made;
    }

    /// The calendar's time so many seconds after the tests' own.
    fn at(seconds: i64) std.Io.Timestamp {
        return Pair.wall.toTimestamp().addDuration(.fromSeconds(seconds));
    }
};

test "early data is told with what the client remembers, its keys and its packets" {
    var kept: Kept = undefined;
    try kept.init();
    defer kept.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(kept.setup(0));
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("3s"));
    }
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(kept.setup(60)));
        defer pair.deinit();
        const id = try pair.client.openEarly(.bidirectional);
        try expect.equal(@as(usize, 3), try pair.client.writeParts(id, &.{"ask"}, .end));
        try pair.handshake();
        try pair.pass(.literal("3s"));
    }
    var client = try told.read(.client);
    defer client.deinit();
    var server = try told.read(.server);
    defer server.deinit();
    const restored = try client.first("quic:parameters_restored");
    try std.testing.expect(Log.at(restored, "initial_max_data").?.integer > 0);
    try expect.equal(@as(usize, 0), server.count("quic:parameters_restored"));
    _ = try client.with("quic:packet_sent", "header.packet_type", "0RTT");
    _ = try server.with("quic:packet_received", "header.packet_type", "0RTT");
    for ([_]*const Log{ &client, &server }) |log| {
        _ = try log.with("quic:key_updated", "key_type", "client_0rtt_secret");
        _ = try log.with("quic:key_discarded", "key_type", "client_0rtt_secret");
    }
}

test "a fault ends the connection by its name, at the end that found it and at the other" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        try pair.handshake();
        try pair.say(.client, &.{.handshake_done});
        try pair.expectFault(.server, error.ServerOnlyFrame, .protocol_violation);
    }
    for (std.enums.values(Role), [_][]const u8{ "remote", "local" }) |role, side| {
        var log = try told.read(role);
        defer log.deinit();
        const closed = try log.first("quic:connection_closed");
        try Log.expectText(closed, "initiator", side);
        try Log.expectText(closed, "connection_error", "protocol_violation");
        try Log.expectNumber(closed, "error_code", 0x0a);
        try Log.expectText(closed, "trigger", "error");
    }
}

test "a handshake that fails has the alert in its name" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    var alert: u8 = undefined;
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{ .is_pin_wrong = true }));
        defer pair.deinit();
        _ = try pair.wait(.server, .closed);
        alert = pair.client.alertSent().?;
    }
    var name: [32]u8 = undefined;
    const expected = try std.mem.concat(gpa, u8, &.{ "crypto_error_0x1", try std.mem.print(&name, "{x:0>2}", .{alert}) });
    defer gpa.free(expected);
    for (std.enums.values(Role)) |role| {
        var log = try told.read(role);
        defer log.deinit();
        try Log.expectText(try log.first("quic:connection_closed"), "connection_error", expected);
    }
}

test "a silent connection ends by its idle time, and by nobody" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        var setup = told.setup(.{});
        setup.client.idle = .literal("10s");
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("11s"));
    }
    var log = try told.read(.client);
    defer log.deinit();
    const closed = try log.first("quic:connection_closed");
    try Log.expectText(closed, "trigger", "idle_timeout");
    try Log.expectNone(closed, "initiator");
}

test "a peer's words cannot write into the trace" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    const words = "\"}}\n\x1e{\"time\":0,\"name\":\"quic:forged\",\"data\":{}}\n";
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        try pair.handshake();
        pair.client.close(pair.now, 0, words);
        _ = try pair.wait(.server, .closed);
    }
    var log = try told.read(.server);
    defer log.deinit();
    try expect.equal(@as(usize, 0), log.count("quic:forged"));
    try Log.expectText(try log.first("quic:connection_closed"), "reason", words);
}

test "no trace has what was said, nor what ends a connection for whoever knows it" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    const secret = "the password is swordfish";
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{ .preferred = Pair.at_desk, .gives_ids = true }));
        defer pair.deinit();
        try pair.handshake();
        const id = try pair.client.open(.bidirectional);
        _ = try pair.client.write(id, secret);
        try pair.server.sendDatagram(pair.now, secret, .{});
        try pair.pass(.literal("3s"));
    }
    const reset = std.fmt.bytesToHex(Pair.reset_token.bytes, .lower);
    const other_reset = std.fmt.bytesToHex(Pair.at_desk.told.reset_token.bytes, .lower);
    const in_hex = std.fmt.bytesToHex(secret, .lower);
    for (std.enums.values(Role)) |role| {
        var log = try told.read(role);
        defer log.deinit();
        for ([_][]const u8{ secret, &in_hex, &reset, &other_reset }) |hidden| try std.testing.expect(std.mem.find(u8, log.bytes, hidden) == null);
    }
}

/// What a connection cost, and what it did.
const Cost = struct { allocations: usize, datagrams: std.enums.EnumArray(Role, u64), bytes: std.enums.EnumArray(Role, u64), now: time.Instant };

fn costOf(setup: Pair.Setup) !Cost {
    var counted: std.testing.FailingAllocator = .init(gpa, .{});
    var made = setup;
    made.gpa = counted.allocator();
    made.weather = .{ .lost = 5, .jitter = .literal("15ms") };
    var pair: Pair = undefined;
    try pair.init(made);
    defer pair.deinit();
    try live(&pair);
    return .{ .allocations = counted.allocations, .datagrams = pair.datagrams, .bytes = pair.bytes, .now = pair.now };
}

test "a trace changes nothing of what a connection does, and takes no memory of its own, be it read or full" {
    const without = try costOf(.{});
    for ([_]usize{ plenty, Trace.min_memory }) |room| {
        var told: Told = undefined;
        try told.init(room);
        defer told.deinit();
        try expect.equalDeep(without, try costOf(told.setup(.{})));
    }
}

test "a trace nobody reads says in the end how much it left out" {
    var told: Told = undefined;
    try told.init(Trace.min_memory);
    defer told.deinit();
    _ = try costOf(told.setup(.{}));
    var log: Log = try .of(&told.client);
    defer log.deinit();
    try log.check();
    var left_out: i64 = 0;
    var notices = log.all("loglevel:warning");
    while (notices.next()) |notice| left_out += Log.at(notice, "events_left_out").?.integer;
    try std.testing.expect(left_out > 100);
}

test "a trace serves one connection, and one that is refused leaves it unused" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    const endless: [4096]u8 = @splat(1);
    var refused: Pair = undefined;
    try expect.failure(error.InvalidOptions, refused.init(told.setup(.{ .token = &endless })));
    try std.testing.expect(told.client.stage.load(.acquire) == .unused and told.server.stage.load(.acquire) == .unused);
    {
        var pair: Pair = undefined;
        try pair.init(told.setup(.{}));
        defer pair.deinit();
        var other: Pair = undefined;
        try expect.failure(error.InvalidOptions, other.init(told.setup(.{})));
    }
    var again: Pair = undefined;
    try expect.failure(error.InvalidOptions, again.init(told.setup(.{})));
    var log = try told.read(.client);
    defer log.deinit();
    try expect.equal(@as(usize, 1), log.count("quic:connection_started"));
}

test "the program's events stand in the connection's trace, and go nowhere without one" {
    var told: Told = undefined;
    try told.init(plenty);
    defer told.deinit();
    {
        var pair: Pair = undefined;
        var setup = told.setup(.{});
        setup.server.qlog = null;
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        pair.client.note(pair.now, "game:tick", .{ .number = @as(u32, 7) });
        pair.server.note(pair.now, "game:tick", .{ .number = @as(u32, 8) });
    }
    var log = try told.read(.client);
    defer log.deinit();
    try expect.equal(@as(usize, 1), log.count("game:tick"));
    try Log.expectNumber(try log.first("game:tick"), "number", 7);
    try std.testing.expect(told.server.stage.load(.acquire) == .unused);
}
