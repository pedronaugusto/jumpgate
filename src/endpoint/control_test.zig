const std = @import("std");
const builtin = @import("builtin");
const shakedown = @import("shakedown");
const wire = @import("../wire.zig");
const control = @import("control.zig");
const inlet = @import("inlet.zig");
const expect = shakedown.expect;
const IpAddress = std.Io.net.IpAddress;

const is_apple = builtin.target.os.tag.isDarwin();
const has_ip4 = switch (builtin.target.os.tag) {
    .linux, .windows, .freebsd => true,
    else => is_apple,
};

test "a mark is written as the system reads it, and none takes no control data" {
    const ip4: IpAddress = try .parse("192.0.2.1", 4433);
    const ip6: IpAddress = try .parse("2001:db8::1", 4433);
    const mapped: IpAddress = .{ .ip6 = .{ .bytes = @as([10]u8, @splat(0)) ++ .{ 0xff, 0xff, 192, 0, 2, 1 }, .port = 4433 } };
    var room: control.Outgoing = undefined;
    for ([_]*const IpAddress{ &ip4, &ip6, &mapped }) |to| try expect.equal(@as(usize, 0), control.forSend(&room, to, .none, null).len);
    // What goes to IPv6 has the kind it also comes with, on every system.
    for ([_]wire.Mark{ .ect0, .ect1, .ce }) |mark| try expect.equal(mark, control.markOf(control.forSend(&room, &ip6, mark, null)));
    // An address of IPv4 in one of IPv6 is one of IPv4, and has no mark where the system does not take it from such a socket.
    var other: control.Outgoing = undefined;
    const to_mapped = control.forSend(&other, &mapped, .ect0, null);
    const does_know_both = builtin.target.os.tag == .linux or builtin.target.os.tag == .windows;
    try expect.equalSlices(u8, if (does_know_both) control.forSend(&room, &ip4, .ect0, null) else "", to_mapped);
    try expect.equal(has_ip4, control.forSend(&room, &ip4, .ect0, null).len > 0);
}

test "the bytes are those of 64-bit Linux and of Apple's systems" {
    const ip4: IpAddress = try .parse("192.0.2.1", 4433);
    var room: control.Outgoing = undefined;
    const written = control.forSend(&room, &ip4, .ect0, null);
    if (is_apple) {
        try expect.equalSlices(u8, "\x10\x00\x00\x00" ++ "\x00\x00\x00\x00" ++ "\x03\x00\x00\x00" ++ "\x02\x00\x00\x00", written);
        // It comes as one byte, by another number.
        try expect.equal(wire.Mark.ce, control.markOf("\x0d\x00\x00\x00" ++ "\x00\x00\x00\x00" ++ "\x1b\x00\x00\x00" ++ "\x03"));
    } else if (builtin.target.os.tag == .linux and @sizeOf(usize) == 8) {
        const head = "\x00\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x00" ++ "\x01\x00\x00\x00";
        try expect.equalSlices(u8, "\x14" ++ head ++ "\x02\x00\x00\x00" ++ "\x00\x00\x00\x00", written);
        try expect.equal(wire.Mark.ce, control.markOf("\x11" ++ head ++ "\x03"));
    } else return error.SkipZigTest;
}

test "a mark is found behind other control data, and none where that is cut short or makes no sense" {
    const ip6: IpAddress = try .parse("2001:db8::1", 4433);
    var room: control.Outgoing = undefined;
    const mark = control.forSend(&room, &ip6, .ce, null);
    // Another message before it: the same with a type nobody has.
    var both: [2 * room.len]u8 = undefined;
    @memcpy(both[0..mark.len], mark);
    @memcpy(both[mark.len..][0..mark.len], mark);
    const type_at = @as(usize, if (builtin.target.os.tag == .linux or builtin.target.os.tag == .windows) @sizeOf(usize) else 4) + 4;
    both[type_at] = 0x7e;
    try expect.equal(wire.Mark.ce, control.markOf(both[0 .. 2 * mark.len]));
    for (0..16) |len| try expect.equal(wire.Mark.none, control.markOf(both[0 .. mark.len + len]));
    try expect.equal(wire.Mark.none, control.markOf(&@as([64]u8, @splat(0))));
    try expect.equal(wire.Mark.none, control.markOf(&@as([64]u8, @splat(0xff))));
    try expect.equal(wire.Mark.none, control.markOf(mark[0..8]));
}

test "how long the datagrams of one send are goes with it, behind a mark, and comes back by another number" {
    const ip4: IpAddress = try .parse("192.0.2.1", 4433);
    var room: control.Outgoing = undefined;
    const alone = control.forSend(&room, &ip4, .none, 1200);
    if (builtin.target.os.tag != .linux or @sizeOf(usize) != 8 or builtin.target.cpu.arch.endian() != .little) {
        if (builtin.target.os.tag != .windows and builtin.target.os.tag != .linux) try expect.equal(@as(usize, 0), alone.len);
        return error.SkipZigTest;
    }
    const cut = "\x12\x00\x00\x00\x00\x00\x00\x00" ++ "\x11\x00\x00\x00" ++ "\x67\x00\x00\x00" ++ "\xb0\x04" ++ "\x00\x00\x00\x00\x00\x00";
    try expect.equalSlices(u8, cut, alone);
    const both = control.forSend(&room, &ip4, .ect0, 1200);
    try expect.equalSlices(u8, cut, both[both.len - cut.len ..]);
    try expect.equal(wire.Mark.ect0, control.markOf(both));
    try std.testing.expect(control.lengthOf(both) == null);
    const came = "\x14\x00\x00\x00\x00\x00\x00\x00" ++ "\x11\x00\x00\x00" ++ "\x68\x00\x00\x00" ++ "\xb0\x04\x00\x00" ++ "\x00\x00\x00\x00";
    try expect.equal(@as(?usize, 1200), control.lengthOf(came));
    var message: std.Io.net.IncomingMessage = .init;
    var bytes: [2500]u8 = undefined;
    message.data = &bytes;
    var with = came.*;
    message.control = &with;
    var parts: inlet.Parts = .init(&message);
    for ([_]usize{ 1200, 1200, 100 }) |len| try expect.equal(len, parts.next().?.data.len);
    try std.testing.expect(parts.next() == null);
}

test "a message that does not say how long its datagrams are is one, an empty one too" {
    var message: std.Io.net.IncomingMessage = .init;
    var bytes: [2500]u8 = undefined;
    for ([_]usize{ 2500, 0 }) |len| {
        message.data = bytes[0..len];
        var parts: inlet.Parts = .init(&message);
        try expect.equal(len, parts.next().?.data.len);
        try std.testing.expect(parts.next() == null);
    }
}
