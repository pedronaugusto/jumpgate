const shakedown = @import("shakedown");
const Code = @import("code.zig").Code;
const Version = @import("version.zig").Version;
const expect = shakedown.expect;

test "a TLS alert is a code of its own, and only those are alerts" {
    for (0..256) |description| {
        const alert: u8 = @intCast(description); // safe: below 256
        const code: Code = .fromAlert(alert);
        try expect.equal(0x0100 + @as(u62, alert), @backingInt(code));
        try expect.equalDeep(@as(?u8, alert), code.alert());
    }
    for ([_]Code{ .no_error, .no_viable_path, @fromBackingInt(@as(u62, 0xff)), @fromBackingInt(@as(u62, 0x200)), @fromBackingInt(@as(u62, 0x1_0100)) }) |code| {
        try expect.equalDeep(@as(?u8, null), code.alert());
    }
}

test "versions of the form 0x?a?a?a?a are reserved" {
    for ([_]u32{ 0x0a0a0a0a, 0x1a2a3a4a, 0xfafafafa }) |version| try expect.equal(true, @as(Version, @fromBackingInt(version)).isReserved());
    for ([_]Version{ .negotiation, .v1, @fromBackingInt(@as(u32, 0x1a2a3a4b)), @fromBackingInt(@as(u32, 0xff00001d)) }) |version| try expect.equal(false, version.isReserved());
}
