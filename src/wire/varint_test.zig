const std = @import("std");
const shakedown = @import("shakedown");
const varint = @import("varint.zig");
const hex = @import("../testing/hex.zig").hex;
const expect = shakedown.expect;
const gen = shakedown.gen;

test "the examples of RFC 9000 appendix A.1 are read" {
    const examples = [_]struct { []const u8, u62 }{
        .{ hex("c2197c5eff14e88c"), 151_288_809_941_952_652 },
        .{ hex("9d7f3e7d"), 494_878_333 },
        .{ hex("7bbd"), 15_293 },
        .{ hex("25"), 37 },
        .{ hex("4025"), 37 },
    };
    for (examples) |example| {
        const bytes, const value = example;
        try expect.equalDeep(varint.Decoded{ .value = value, .len = bytes.len }, try varint.decode(bytes));
    }
}

test "a number is written in the fewest bytes" {
    const cases = [_]struct { u62, usize }{
        .{ 0, 1 },             .{ 63, 1 },
        .{ 64, 2 },            .{ 16_383, 2 },
        .{ 16_384, 4 },        .{ 1_073_741_823, 4 },
        .{ 1_073_741_824, 8 }, .{ std.math.maxInt(u62), 8 },
    };
    for (cases) |case| {
        const value, const len = case;
        var buffer: [varint.max_len]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buffer);
        try varint.write(&w, value);
        try expect.equal(len, w.end);
        try expect.equal(len, varint.encodedLen(value));
        try expect.equalDeep(varint.Decoded{ .value = value, .len = len }, try varint.decode(w.buffered()));
    }
}

test "any number, in any length that holds it, is read back, and no prefix of it is" {
    try shakedown.check(std.testing.allocator, {}, anyLength, .{ .cases = 2000 });
}

fn anyLength(_: void, case: *shakedown.Case) !void {
    const value = gen.int(case.source, u62) >> gen.intRange(case.source, u6, 0, 61);
    const len = gen.enumValue(case.source, varint.Len);
    var buffer: [varint.max_len]u8 = undefined;
    if (varint.Len.least(value).bytes() > len.bytes()) return expect.failure(error.ValueTooLarge, varint.encode(&buffer, value, len));
    const bytes = try varint.encode(&buffer, value, len);
    try expect.equal(len.bytes(), bytes.len);
    try expect.equalDeep(varint.Decoded{ .value = value, .len = bytes.len }, try varint.decode(bytes));
    for (0..bytes.len) |cut| try expect.failure(error.Truncated, varint.decode(bytes[0..cut]));
}
