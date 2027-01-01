//! How a trace writes times, bytes, error codes and the words of a peer.
const std = @import("std");
const expect = @import("shakedown").expect;
const text = @import("text.zig");

const gpa = std.testing.allocator;

/// Holds what is written of `value` against `expected`.
fn expectWritten(expected: []const u8, value: anytype) !void {
    var buffer: [64]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    var json: text.Json = .{ .writer = &writer, .options = text.options };
    try json.write(value);
    try expect.equalSlices(u8, expected, writer.buffered());
}

/// The one field of a peer's words, read back. Null where there is none.
fn readReason(memory: std.mem.Allocator, words: []const u8) !?struct { key: []const u8, value: []const u8 } {
    var buffer: [1024]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    var json: text.Json = .{ .writer = &writer, .options = text.options };
    try json.beginObject();
    try text.reason(&json, words);
    try json.endObject();
    const object = (try std.json.parseFromSliceLeaky(std.json.Value, memory, writer.buffered(), .{ .allocate = .alloc_always })).object;
    try std.testing.expect(object.count() <= 1);
    var entries = object.iterator();
    const entry = entries.next() orelse return null;
    return .{ .key = entry.key_ptr.*, .value = entry.value_ptr.string };
}

test "a time is in milliseconds, to the nanosecond, and never below zero" {
    try expectWritten("0.000000", text.Milliseconds.of(0));
    try expectWritten("1.000001", text.Milliseconds.of(1_000_001));
    try expectWritten("12345.678900", text.Milliseconds.of(12_345_678_900));
    try expectWritten("0.000000", text.Milliseconds.of(-5));
    try expectWritten("0.025000", text.Milliseconds.ofMicroseconds(25));
    // More than there is stays the most there is.
    try expectWritten("18446744073709.551615", text.Milliseconds.ofMicroseconds(std.math.maxInt(u64)));
}

test "bytes are a hexstring in lower case" {
    try expectWritten("\"\"", text.Hex{ .bytes = "" });
    try expectWritten("\"00ff1a\"", text.Hex{ .bytes = &.{ 0x00, 0xff, 0x1a } });
}

test "a number a double cannot hold is a string" {
    try expectWritten("9007199254740991", @as(u62, 9007199254740991));
    try expectWritten("\"4611686018427387903\"", @as(u62, std.math.maxInt(u62)));
}

test "an error has the standard's name, the handshake's its alert, and another none" {
    try expectWritten("\"no_error\"", text.ErrorName{ .code = .no_error });
    try expectWritten("\"flow_control_error\"", text.ErrorName{ .code = .flow_control_error });
    try expectWritten("\"crypto_error_0x128\"", text.ErrorName{ .code = .fromAlert(0x28) });
    try expectWritten("\"crypto_error_0x100\"", text.ErrorName{ .code = .fromAlert(0) });
    try expectWritten("\"unknown\"", text.ErrorName{ .code = @fromBackingInt(@as(u62, 0x4000)) });
}

test "a peer's words are escaped, and none are not told" {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const nasty = "\"}\n\x1e{\"time\":0}\\ \x00 \x7f é";
    const told = (try readReason(arena.allocator(), nasty)).?;
    try expect.equalSlices(u8, "reason", told.key);
    try expect.equalSlices(u8, nasty, told.value);
    try std.testing.expect(try readReason(arena.allocator(), "") == null);

    // Neither what parts two records nor what ends one stands in the text itself.
    var buffer: [256]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    var json: text.Json = .{ .writer = &writer, .options = text.options };
    try json.beginObject();
    try text.reason(&json, nasty);
    try json.endObject();
    try std.testing.expect(std.mem.findAny(u8, writer.buffered(), "\n\x1e\x00") == null);
}

test "a peer's words are cut to what is written, after a whole character" {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const long: [text.max_words + 1]u8 = @splat('a');
    try expect.equal(@as(usize, text.max_words), (try readReason(arena.allocator(), &long)).?.value.len);
    try expect.equal(@as(usize, text.max_words), (try readReason(arena.allocator(), long[0..text.max_words])).?.value.len);
    // The last character would be cut in two.
    var wide: [1 + 2 * 64]u8 = undefined;
    wide[0] = 'a';
    for (0..64) |i| wide[1 + 2 * i ..][0..2].* = "é".*;
    const told = (try readReason(arena.allocator(), &wide)).?;
    try expect.equalSlices(u8, "reason", told.key);
    try expect.equalSlices(u8, wide[0 .. text.max_words - 1], told.value);
}

test "words that are not UTF-8 are told as bytes, and as few" {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const told = (try readReason(arena.allocator(), "\xff\xfe")).?;
    try expect.equalSlices(u8, "reason_bytes", told.key);
    try expect.equalSlices(u8, "fffe", told.value);
    const long: [1000]u8 = @splat(0xff);
    try expect.equal(@as(usize, 2 * text.max_words), (try readReason(arena.allocator(), &long)).?.value.len);
}
