const std = @import("std");
const shakedown = @import("shakedown");
const stream = @import("stream.zig");
const ConnectionId = @import("ConnectionId.zig");
const ResetToken = @import("ResetToken.zig");
const StreamId = stream.StreamId;
const expect = shakedown.expect;
const gen = shakedown.gen;

test "the two low bits say who opened a stream and which way it goes" {
    const cases = [_]struct { u62, stream.Role, stream.Direction }{
        .{ 0, .client, .bidirectional },
        .{ 1, .server, .bidirectional },
        .{ 2, .client, .unidirectional },
        .{ 3, .server, .unidirectional },
    };
    for (cases) |case| {
        const low, const role, const direction = case;
        for ([_]u60{ 0, 1, 77, std.math.maxInt(u60) }) |index| {
            const id: StreamId = .init(role, direction, index);
            try expect.equal(@as(u62, index) * 4 + low, id.int());
            try expect.equal(role, id.initiator());
            try expect.equal(direction, id.direction());
            try expect.equal(index, id.index());
        }
    }
}

test "every number of 62 bits is a stream's id" {
    try shakedown.check(std.testing.allocator, {}, anyId, .{ .cases = 1000 });
}

fn anyId(_: void, case: *shakedown.Case) !void {
    const id: StreamId = .fromInt(gen.int(case.source, u62));
    try expect.equal(id, StreamId.init(id.initiator(), id.direction(), id.index()));
}

test "a limit counts streams, so the first past it has the limit as its index" {
    const id: StreamId = .init(.client, .bidirectional, 7);
    try expect.equal(false, id.isWithin(.literal(0)));
    try expect.equal(false, id.isWithin(.literal(7)));
    try expect.equal(true, id.isWithin(.literal(8)));
    try expect.equal(true, StreamId.init(.server, .unidirectional, std.math.maxInt(u60)).isWithin(.literal(1 << 60)));
}

test "a connection id is its bytes, 20 at most" {
    var bytes: [21]u8 = @splat(0xab);
    for (0..21) |len| {
        const id: ConnectionId = try .init(bytes[0..len]);
        try expect.equalSlices(u8, bytes[0..len], id.slice());
        try expect.equal(true, id.eql(&id));
        try expect.equal(len == 0, id.eql(&.empty));
        // A copy, not a view of the bytes it was made from.
        bytes[0] ^= 1;
        if (len > 0) try expect.equal(@as(u8, 0xab), id.slice()[0]);
        bytes[0] ^= 1;
    }
    try expect.failure(error.ConnectionIdTooLong, ConnectionId.init(&bytes));
}

test "a reset token matches itself alone" {
    const token: ResetToken = .{ .bytes = @splat(7) };
    try expect.equal(true, token.matches(&token.bytes));
    for (0..ResetToken.len) |at| {
        var other = token;
        other.bytes[at] ^= 0x80;
        try expect.equal(false, token.matches(&other.bytes));
    }
}
