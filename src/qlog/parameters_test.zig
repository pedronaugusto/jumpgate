//! Transport parameters as a trace has them.
const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const Log = @import("../testing/Log.zig");
const text = @import("text.zig");
const parameters_of = @import("parameters.zig");
const Value = std.json.Value;

const gpa = std.testing.allocator;

/// Each with another number, so that none stands for another.
fn given() !wire.Parameters {
    return .{
        .original_destination_connection_id = try .init("original"),
        .initial_source_connection_id = try .init("source"),
        .retry_source_connection_id = try .init("retry"),
        .stateless_reset_token = .{ .bytes = @splat(0x77) },
        .preferred_address = .{
            .ip4 = .{ .bytes = .{ 192, 0, 2, 99 }, .port = 4433 },
            .connection_id = try .init("other"),
            .reset_token = .{ .bytes = @splat(0x78) },
        },
        .max_idle_timeout = .fromRaw(30_000),
        .max_udp_payload_size = .literal(1472),
        .initial_max_data = 1000,
        .initial_max_stream_data_bidi_local = 1001,
        .initial_max_stream_data_bidi_remote = 1002,
        .initial_max_stream_data_uni = 1003,
        .initial_max_streams_bidi = .literal(100),
        .initial_max_streams_uni = .literal(3),
        .ack_delay_exponent = .literal(4),
        .max_ack_delay = .literal(26),
        .disable_active_migration = true,
        .active_connection_id_limit = .literal(5),
        .max_datagram_frame_size = 65535,
        .reset_stream_at = true,
        .version_information = .{ .chosen = .v1, .available = .default, .other = @fromBackingInt(@as(u32, 0x1a2a_3a4a)) },
    };
}

const Written = struct { json: []const u8, value: Value };

fn written(memory: std.mem.Allocator, parameters: *const wire.Parameters, is_restored: bool) !Written {
    var out: std.Io.Writer.Allocating = .init(memory);
    var json: text.Json = .{ .writer = &out.writer, .options = text.options };
    try json.beginObject();
    try if (is_restored) parameters_of.writeRestored(&json, parameters) else parameters_of.write(&json, parameters);
    try json.endObject();
    return .{ .json = out.written(), .value = try std.json.parseFromSliceLeaky(Value, memory, out.written(), .{}) };
}

test "every parameter stands under its name, without the reset token and the address that has one" {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const parameters = try given();
    const all = try written(arena.allocator(), &parameters, false);
    const value = all.value;
    try Log.expectText(value, "original_destination_connection_id", &std.fmt.bytesToHex("original", .lower));
    try Log.expectText(value, "initial_source_connection_id", &std.fmt.bytesToHex("source", .lower));
    try Log.expectText(value, "retry_source_connection_id", &std.fmt.bytesToHex("retry", .lower));
    try Log.expectNumber(value, "max_idle_timeout", 30_000);
    try Log.expectNumber(value, "max_udp_payload_size", 1472);
    try Log.expectNumber(value, "initial_max_data", 1000);
    try Log.expectNumber(value, "initial_max_stream_data_bidi_local", 1001);
    try Log.expectNumber(value, "initial_max_stream_data_bidi_remote", 1002);
    try Log.expectNumber(value, "initial_max_stream_data_uni", 1003);
    try Log.expectNumber(value, "initial_max_streams_bidi", 100);
    try Log.expectNumber(value, "initial_max_streams_uni", 3);
    try Log.expectNumber(value, "ack_delay_exponent", 4);
    try Log.expectNumber(value, "max_ack_delay", 26);
    try Log.expectTrue(value, "disable_active_migration");
    try Log.expectNumber(value, "active_connection_id_limit", 5);
    try Log.expectNumber(value, "max_datagram_frame_size", 65535);
    try Log.expectTrue(value, "reset_stream_at");
    try Log.expectText(value, "version_information.chosen_version.name", "v1");
    const available = Log.at(value, "version_information.available_versions").?.array.items;
    try expect.equal(@as(usize, 3), available.len);
    try Log.expectText(available[1], "name", "v2");
    try Log.expectText(available[2], "name", "reserved");
    try Log.expectNone(value, "stateless_reset_token");
    try Log.expectNone(value, "preferred_address");
    try std.testing.expect(std.mem.find(u8, all.json, "7777") == null);
    try std.testing.expect(std.mem.find(u8, all.json, "7878") == null);
}

test "an id that was not given is not told" {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const value = (try written(arena.allocator(), &.{}, false)).value;
    try Log.expectNone(value, "original_destination_connection_id");
    try Log.expectNone(value, "retry_source_connection_id");
    try Log.expectNumber(value, "max_idle_timeout", 0);
}

test "what a client restores is what it may remember, and nothing of the connection it had" {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const parameters = try given();
    const value = (try written(arena.allocator(), &parameters, true)).value;
    try Log.expectNumber(value, "initial_max_data", 1000);
    try Log.expectNumber(value, "initial_max_streams_bidi", 100);
    try Log.expectNumber(value, "max_datagram_frame_size", 65535);
    try Log.expectTrue(value, "reset_stream_at");
    for ([_][]const u8{
        "original_destination_connection_id", "initial_source_connection_id", "retry_source_connection_id",
        "stateless_reset_token",              "preferred_address",            "ack_delay_exponent",
        "max_ack_delay",                      "version_information",
    }) |name| try Log.expectNone(value, name);
}
