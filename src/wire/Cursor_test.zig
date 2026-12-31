const std = @import("std");
const shakedown = @import("shakedown");
const Cursor = @import("Cursor.zig");
const expect = shakedown.expect;
const gen = shakedown.gen;

test "fields are read off the front, and what is left stays" {
    var cursor: Cursor = .init("\x01\x02\x03\x02xyz");
    try expect.equal(@as(u8, 1), try cursor.int(u8));
    try expect.equal(@as(u16, 0x0203), try cursor.int(u16));
    try expect.equalSlices(u8, "xy", try cursor.prefixed());
    try expect.failure(error.Truncated, cursor.array(2));
    try expect.equalSlices(u8, "z", cursor.rest);
    try expect.equalSlices(u8, "z", try cursor.array(1));
    try expect.equal(true, cursor.isEmpty());
    try expect.failure(error.Truncated, cursor.int(u8));
    try expect.failure(error.Truncated, cursor.number());
}

test "a length past what a slice can have is a length past the end" {
    var cursor: Cursor = .init("\xff\xff\xff\xff\xff\xff\xff\xffx");
    try expect.failure(error.Truncated, cursor.prefixed());
}

test "any calls take from the front what they give, and a refused one takes nothing" {
    try shakedown.check(std.testing.allocator, {}, anyCalls, .{ .cases = 2000 });
}

fn anyCalls(_: void, case: *shakedown.Case) !void {
    var buffer: [64]u8 = undefined;
    const bytes = gen.bytesInto(case.source, &buffer);
    var cursor: Cursor = .init(bytes);
    while (case.source.more(8)) {
        const before = cursor.rest;
        const count = gen.intRange(case.source, usize, 0, 70);
        if (cursor.take(count)) |taken| {
            try expect.equalSlices(u8, before[0..count], taken);
            try expect.equalSlices(u8, before[count..], cursor.rest);
        } else |err| {
            try expect.equal(error.Truncated, err);
            try expect.equal(before.len, cursor.rest.len);
            try std.testing.expect(count > before.len);
        }
    }
}
