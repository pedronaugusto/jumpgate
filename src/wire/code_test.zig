const std = @import("std");
const shakedown = @import("shakedown");
const Code = @import("code.zig").Code;
const Version = @import("version.zig").Version;
const Spoken = @import("version.zig").Spoken;
const Order = @import("version.zig").Order;
const expect = shakedown.expect;

test "a TLS alert is a code of its own, and only those are alerts" {
    for (0..256) |description| {
        const alert: u8 = @intCast(description); // safe: below 256
        const code: Code = .fromAlert(alert);
        try expect.equal(0x0100 + @as(u62, alert), @backingInt(code));
        try expect.equalDeep(@as(?u8, alert), code.alert());
    }
    for ([_]Code{ .no_error, .no_viable_path, .version_negotiation_error, @fromBackingInt(@as(u62, 0xff)), @fromBackingInt(@as(u62, 0x200)), @fromBackingInt(@as(u62, 0x1_0100)) }) |code| {
        try expect.equalDeep(@as(?u8, null), code.alert());
    }
}

test "versions of the form 0x?a?a?a?a are reserved" {
    for ([_]u32{ 0x0a0a0a0a, 0x1a2a3a4a, 0xfafafafa }) |version| try expect.equal(true, @as(Version, @fromBackingInt(version)).isReserved());
    for ([_]Version{ .negotiation, .v1, @fromBackingInt(@as(u32, 0x1a2a3a4b)), @fromBackingInt(@as(u32, 0xff00001d)) }) |version| try expect.equal(false, version.isReserved());
}

test "an order of versions has each once, and picks its own first that the other has" {
    try expect.failure(error.NoVersions, Order.init(&.{}));
    try expect.failure(error.RepeatedVersion, Order.init(&.{ .v1, .v2, .v1 }));
    const older_first: Order = try .init(&.{ .v1, .v2 });
    const newer_first: Order = try .init(&.{ .v2, .v1 });
    const newer_alone: Order = try .init(&.{.v2});
    const older_alone: Order = try .init(&.{.v1});
    try expect.equalDeep(@as(?Spoken, .v1), older_first.choose(&newer_first));
    try expect.equalDeep(@as(?Spoken, .v2), newer_first.choose(&older_first));
    try expect.equalDeep(@as(?Spoken, .v2), older_first.choose(&newer_alone));
    try expect.equalDeep(@as(?Spoken, null), older_alone.choose(&newer_alone));
}

test "the versions spoken are those of RFC 9000 and RFC 9369, and no other" {
    try expect.equal(@as(u32, 1), @backingInt(Spoken.v1.number()));
    try expect.equal(@as(u32, 0x6b33_43cf), @backingInt(Spoken.v2.number()));
    for (std.enums.values(Spoken)) |spoken| try expect.equalDeep(@as(?Spoken, spoken), spoken.number().spoken());
    for ([_]u32{ 0, 2, 0x6b33_43ce, 0x1a2a_3a4a }) |number| try expect.equalDeep(@as(?Spoken, null), @as(Version, @fromBackingInt(number)).spoken());
}
