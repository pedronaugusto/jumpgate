const std = @import("std");
const shakedown = @import("shakedown");
const packet_number = @import("number.zig");
const PacketNumber = packet_number.PacketNumber;
const Truncated = packet_number.Truncated;
const expect = shakedown.expect;
const gen = shakedown.gen;

const last = std.math.maxInt(u62);

fn numbered(value: u62) PacketNumber {
    return .fromInt(value);
}

test "the examples of RFC 9000 appendix A.2 are cut to 2 and to 3 bytes" {
    const acknowledged = numbered(0xabe8b3);
    try expect.equalDeep(Truncated{ .value = 0x5c02, .len = .two }, try packet_number.truncate(numbered(0xac5c02), acknowledged));
    try expect.equalDeep(Truncated{ .value = 0xace8fe, .len = .three }, try packet_number.truncate(numbered(0xace8fe), acknowledged));
}

test "a distance of 2^7, 2^15 or 2^23 takes a byte more, as erratum 9281 has it" {
    const cases = [_]struct { u62, packet_number.Len }{
        .{ (1 << 7) - 1, .one },    .{ 1 << 7, .two },
        .{ (1 << 15) - 1, .two },   .{ 1 << 15, .three },
        .{ (1 << 23) - 1, .three }, .{ 1 << 23, .four },
        .{ (1 << 31) - 1, .four },
    };
    for (cases) |case| {
        const distance, const len = case;
        try expect.equal(len, (try packet_number.truncate(numbered(1000 + distance), numbered(1000))).len);
        // Nothing acknowledged yet: the distance is one more than the number.
        try expect.equal(len, (try packet_number.truncate(numbered(distance - 1), null)).len);
    }
    try expect.failure(error.TooFarAhead, packet_number.truncate(numbered(1000 + (1 << 31)), numbered(1000)));
    try expect.failure(error.TooFarAhead, packet_number.truncate(numbered((1 << 31) - 1), null));
    try expect.failure(error.AlreadyAcknowledged, packet_number.truncate(numbered(5), numbered(5)));
    try expect.failure(error.AlreadyAcknowledged, packet_number.truncate(numbered(4), numbered(5)));
}

test "the example of RFC 9000 appendix A.3 is restored" {
    try expect.equal(numbered(0xa82f9b32), packet_number.restore(.{ .value = 0x9b32, .len = .two }, numbered(0xa82f30ea)));
}

test "a first packet's number is what its bytes say" {
    for ([_]packet_number.Len{ .one, .two, .three, .four }) |len| {
        try expect.equal(numbered(0), packet_number.restore(.{ .value = 0, .len = len }, null));
        try expect.equal(numbered(2), packet_number.restore(.{ .value = 2, .len = len }, null));
    }
}

test "no bytes restore to a number past 2^62-1" {
    try expect.equal(numbered(last), packet_number.restore(.{ .value = 0xff, .len = .one }, numbered(last - 1)));
    try expect.equal(numbered(last - 0xff), packet_number.restore(.{ .value = 0, .len = .one }, numbered(last)));
    try expect.equal(numbered(last), packet_number.restore(.{ .value = 0xff, .len = .one }, numbered(last)));
}

test "the number after the last is none" {
    try expect.equalDeep(@as(?PacketNumber, numbered(1)), numbered(0).next());
    try expect.equalDeep(@as(?PacketNumber, null), numbered(last).next());
}

test "whatever a receiver has seen since the acknowledgment, it restores the number that was cut" {
    try shakedown.check(std.testing.allocator, {}, cutAndRestored, .{ .cases = 5000 });
}

fn cutAndRestored(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    // The peer acknowledged `from - 1`, or nothing where `from` is 0.
    const from: u64 = gen.int(s, u62) >> gen.intRange(s, u6, 0, 61);
    const ahead: u64 = gen.int(s, u31) >> gen.intRange(s, u5, 0, 30);
    const number: PacketNumber = .fromInt(@intCast(@min(from + ahead, last))); // safe: at most `last`
    const acknowledged: ?PacketNumber = if (from == 0) null else .fromInt(@intCast(from - 1)); // safe: below 2^62
    const truncated = packet_number.truncate(number, acknowledged) catch |err| switch (err) {
        error.TooFarAhead => return std.testing.expect(ahead == std.math.maxInt(u31)),
        error.AlreadyAcknowledged => return err,
    };
    // The largest it has seen lies between that one and the number before this, or it is what it acknowledged.
    const largest: ?PacketNumber = if (number.int() > from) .fromInt(gen.intRange(s, u62, @intCast(from), number.int() - 1)) else acknowledged; // safe: below 2^62
    try expect.equal(number, packet_number.restore(truncated, largest));
}

test "any bytes restore to a number that ends in them, the nearest to the one expected" {
    try shakedown.check(std.testing.allocator, {}, nearest, .{ .cases = 5000 });
}

fn nearest(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    const len = gen.enumValue(s, packet_number.Len);
    const window = @as(i128, 1) << @intCast(8 * len.bytes()); // safe: at most 32
    const value = gen.intRange(s, u32, 0, @intCast(window - 1)); // safe: at most 32 bits
    const largest: ?PacketNumber = if (gen.boolean(s)) .fromInt(gen.int(s, u62)) else null;
    const restored: i128 = packet_number.restore(.{ .value = value, .len = len }, largest).int();
    try expect.equal(@as(i128, value), @mod(restored, window));
    const expected: i128 = if (largest) |number| @as(i128, number.int()) + 1 else 0;
    for ([_]i128{ restored - window, restored + window }) |other| {
        if (other < 0 or other > last) continue;
        try std.testing.expect(@abs(restored - expected) <= @abs(other - expected));
    }
}
