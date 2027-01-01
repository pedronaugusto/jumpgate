//! Frames as a trace has them: what the draft's fields say, and nothing that is secret.
const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const Log = @import("../testing/Log.zig");
const text = @import("text.zig");
const frames = @import("frames.zig");
const Value = std.json.Value;

const gpa = std.testing.allocator;

/// Frames written as a trace has them, and read back.
const Bench = struct {
    arena: std.heap.ArenaAllocator = .init(gpa),
    /// The JSON text of the last one.
    json: []const u8 = "",

    fn deinit(bench: *Bench) void {
        bench.arena.deinit();
        bench.* = undefined;
    }

    /// The frame of the packet `payload`, which holds no other.
    fn read(bench: *Bench, payload: []const u8) !Value {
        var walk: wire.Frames = .init(payload, .{
            .in = .one_rtt,
            .receiver = .client,
            .max_datagram_frame_size = 65535,
            .takes_reset_stream_at = true,
        });
        const frame = (try walk.next()).?;
        var out: std.Io.Writer.Allocating = .init(bench.arena.allocator());
        var json: text.Json = .{ .writer = &out.writer, .options = text.options };
        try frames.write(&json, &frame, walk.len, .literal(3));
        try std.testing.expect(try walk.next() == null);
        return bench.parse(out.written());
    }

    fn parse(bench: *Bench, json: []const u8) !Value {
        bench.json = json;
        const value = try std.json.parseFromSliceLeaky(Value, bench.arena.allocator(), json, .{});
        try Log.checkFrame(value);
        return value;
    }

    fn of(bench: *Bench, frame: wire.Frame) !Value {
        var payload: [1200]u8 = undefined;
        var w: std.Io.Writer = .fixed(&payload);
        try frame.write(&w);
        const value = try bench.read(w.buffered());
        try Log.expectNumber(value, "raw.length", @floatFromInt(w.end));
        return value;
    }

    fn ofAck(bench: *Bench, report: wire.ack.Report) !Value {
        var payload: [1200]u8 = undefined;
        var w: std.Io.Writer = .fixed(&payload);
        try report.write(&w);
        return bench.read(w.buffered());
    }
};

fn range(smallest: u62, largest: u62) wire.ack.Range {
    return .{ .smallest = .fromInt(smallest), .largest = .fromInt(largest) };
}

test "the ranges of an ACK are the draft's example, the newest first" {
    var bench: Bench = .{};
    defer bench.deinit();
    const ack = try bench.ofAck(.{ .scaled_delay = 25, .ranges = &.{ range(10, 22), range(7, 7), range(4, 5), range(1, 2) } });
    try Log.expectText(ack, "frame_type", "ack");
    // 25 times 2^3 microseconds.
    try Log.expectNumber(ack, "ack_delay", 0.2);
    try std.testing.expect(std.mem.find(u8, bench.json, "\"acked_ranges\":[[10,22],[7],[4,5],[1,2]]") != null);
    try Log.expectNone(ack, "ranges_left_out");
    try Log.expectNone(ack, "ce");
}

test "the counts of marks stand under their names" {
    var bench: Bench = .{};
    defer bench.deinit();
    const ack = try bench.ofAck(.{ .ranges = &.{range(0, 3)}, .ecn = .{ .ect0 = 5, .ect1 = 6, .ce = 7 } });
    try Log.expectNumber(ack, "ect0", 5);
    try Log.expectNumber(ack, "ect1", 6);
    try Log.expectNumber(ack, "ce", 7);
}

test "of an ACK with very many ranges the newest are told, and how many are not" {
    var bench: Bench = .{};
    defer bench.deinit();
    var ranges: [40]wire.ack.Range = undefined;
    for (&ranges, 0..) |*one, i| {
        const number: u62 = 1000 - 2 * @as(u62, @intCast(i)); // safe: below 40
        one.* = range(number, number);
    }
    const ack = try bench.ofAck(.{ .ranges = &ranges });
    const told = Log.at(ack, "acked_ranges").?.array.items;
    try expect.equal(@as(usize, 32), told.len);
    try expect.equal(@as(i64, 1000), told[0].array.items[0].integer);
    try Log.expectNumber(ack, "ranges_left_out", 8);
}

test "frames of numbers have them under the draft's names" {
    var bench: Bench = .{};
    defer bench.deinit();
    try Log.expectText(try bench.of(.{ .padding = 7 }), "frame_type", "padding");
    try Log.expectText(try bench.of(.ping), "frame_type", "ping");
    try Log.expectText(try bench.of(.handshake_done), "frame_type", "handshake_done");

    const reset = try bench.of(.{ .reset_stream = .{ .stream = .fromInt(5), .code = 9, .final_size = 1000 } });
    try Log.expectText(reset, "frame_type", "reset_stream");
    const partly = try bench.of(.{ .reset_stream_at = .{ .stream = .fromInt(5), .code = 9, .final_size = 1000, .reliable_size = 400 } });
    try Log.expectText(partly, "frame_type", "reset_stream_at");
    try Log.expectNumber(partly, "stream_id", 5);
    try Log.expectNumber(partly, "error_code", 9);
    try Log.expectNumber(partly, "final_size", 1000);
    try Log.expectNumber(partly, "reliable_size", 400);
    try Log.expectNumber(reset, "stream_id", 5);
    try Log.expectText(reset, "error", "unknown");
    try Log.expectNumber(reset, "error_code", 9);
    try Log.expectNumber(reset, "final_size", 1000);

    const stop = try bench.of(.{ .stop_sending = .{ .stream = .fromInt(6), .code = 10 } });
    try Log.expectText(stop, "frame_type", "stop_sending");
    try Log.expectNumber(stop, "stream_id", 6);
    try Log.expectNumber(stop, "error_code", 10);

    try Log.expectNumber(try bench.of(.{ .max_data = 77 }), "maximum", 77);
    try Log.expectNumber(try bench.of(.{ .data_blocked = 78 }), "limit", 78);
    try Log.expectNumber(try bench.of(.{ .retire_connection_id = 3 }), "sequence_number", 3);

    const more = try bench.of(.{ .max_stream_data = .{ .stream = .fromInt(4), .maximum = 79 } });
    try Log.expectNumber(more, "stream_id", 4);
    try Log.expectNumber(more, "maximum", 79);
    const held = try bench.of(.{ .stream_data_blocked = .{ .stream = .fromInt(4), .maximum = 80 } });
    try Log.expectText(held, "frame_type", "stream_data_blocked");
    try Log.expectNumber(held, "limit", 80);

    const streams = try bench.of(.{ .max_streams = .{ .direction = .bidirectional, .maximum = .literal(100) } });
    try Log.expectText(streams, "stream_type", "bidirectional");
    try Log.expectNumber(streams, "maximum", 100);
    const waiting = try bench.of(.{ .streams_blocked = .{ .direction = .unidirectional, .maximum = .literal(3) } });
    try Log.expectText(waiting, "stream_type", "unidirectional");
    try Log.expectNumber(waiting, "limit", 3);
}

test "a number above what a double holds is told whole" {
    var bench: Bench = .{};
    defer bench.deinit();
    try Log.expectText(try bench.of(.{ .max_data = std.math.maxInt(u62) }), "maximum", "4611686018427387903");
}

test "of what a frame carries its length is told and none of it" {
    var bench: Bench = .{};
    defer bench.deinit();
    const secret = "arrive at dawn";
    const hidden = [_]wire.Frame{
        .{ .crypto = .{ .offset = 12, .data = secret } },
        .{ .stream = .{ .stream = .fromInt(8), .offset = 12, .data = secret, .fin = true } },
        .{ .datagram = .{ .data = secret } },
        .{ .new_token = secret },
        .{ .path_challenge = secret[0..8].* },
        .{ .path_response = secret[0..8].* },
    };
    const in_hex = std.fmt.bytesToHex(secret[0..8], .lower);
    for (hidden) |frame| {
        const value = try bench.of(frame);
        try Log.expectText(value, "frame_type", @tagName(frame));
        try std.testing.expect(std.mem.find(u8, bench.json, secret[0..8]) == null);
        try std.testing.expect(std.mem.find(u8, bench.json, &in_hex) == null);
        switch (frame) {
            .crypto => {
                try Log.expectNumber(value, "offset", 12);
                try Log.expectNumber(value, "raw.payload_length", secret.len);
            },
            .stream => {
                try Log.expectNumber(value, "stream_id", 8);
                try Log.expectNumber(value, "offset", 12);
                try Log.expectTrue(value, "fin");
                try Log.expectNumber(value, "raw.payload_length", secret.len);
            },
            .datagram => try Log.expectNumber(value, "raw.payload_length", secret.len),
            .new_token => try Log.expectNumber(value, "token.raw.length", secret.len),
            else => {},
        }
    }
}

test "a new connection id is told without the token that ends the connection" {
    var bench: Bench = .{};
    defer bench.deinit();
    const new = try bench.of(.{ .new_connection_id = .{
        .sequence = 4,
        .retire_prior_to = 2,
        .connection_id = try .init(&.{ 0xab, 0xcd, 0x01 }),
        .reset_token = .{ .bytes = @splat(0x77) },
    } });
    try Log.expectText(new, "connection_id", "abcd01");
    try Log.expectNumber(new, "connection_id_length", 3);
    try Log.expectNumber(new, "sequence_number", 4);
    try Log.expectNumber(new, "retire_prior_to", 2);
    try std.testing.expect(std.mem.find(u8, bench.json, "7777") == null);
}

test "an end tells whose code it has, and the peer's words" {
    var bench: Bench = .{};
    defer bench.deinit();
    const failed = try bench.of(.{ .connection_close = .{ .cause = .{ .transport = .{ .code = .fromAlert(0x28), .frame = .crypto } }, .reason = "no \"shared\" suite" } });
    try Log.expectText(failed, "error_space", "transport");
    try Log.expectText(failed, "error", "crypto_error_0x128");
    try Log.expectNumber(failed, "error_code", 0x128);
    try Log.expectNumber(failed, "trigger_frame_type_value", 0x06);
    try Log.expectText(failed, "reason", "no \"shared\" suite");

    const done = try bench.of(.{ .connection_close = .{ .cause = .{ .application = 42 }, .reason = "\xff" } });
    try Log.expectText(done, "error_space", "application");
    try Log.expectNumber(done, "error_code", 42);
    try Log.expectText(done, "reason_bytes", "ff");
    try Log.expectNone(done, "reason");
}

test "a frame of an unknown type has its number" {
    var bench: Bench = .{};
    defer bench.deinit();
    var out: std.Io.Writer.Allocating = .init(bench.arena.allocator());
    var json: text.Json = .{ .writer = &out.writer, .options = text.options };
    try frames.writeUnknown(&json, @fromBackingInt(@as(u62, 0x1234)));
    const value = try bench.parse(out.written());
    try Log.expectText(value, "frame_type", "unknown");
    try Log.expectNumber(value, "frame_type_value", 0x1234);
}
