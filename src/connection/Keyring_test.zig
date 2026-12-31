const std = @import("std");
const expect = @import("shakedown").expect;
const hex = @import("../testing/hex.zig").hex;
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Keyring = @import("Keyring.zig");
const Instant = time.Instant;
const packet = wire.packet;

// RFC 9001 appendix A.
const client_id = hex("8394c8f03e515708");
const server_id = hex("f067a5502a4262b5");
const answer = hex("02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200" ++
    "130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304");
const answer_packet = hex("cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb3" ++
    "8cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84" ++
    "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee");
const short_secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
const short_packet = hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");

const keep: time.Span = .literal("1s");

fn at(seconds: i64) Instant {
    return Instant.epoch.saturatingAdd(time.Span.literal("1s").saturatingMul(seconds));
}

fn open(keyring: *Keyring, now: Instant, datagram: []u8, largest: ?wire.PacketNumber) !?Keyring.Opened {
    var packets: packet.Packets = .init(datagram, .literal(0));
    const found = (try packets.next()) orelse return error.NoPacket;
    return keyring.open(now, &found.sealed, largest, keep);
}

test "the server's Initial packet of RFC 9001 appendix A.3 is sealed by a server and opened by the client" {
    const id: wire.ConnectionId = try .init(client_id);
    var server: Keyring = .{};
    defer server.deinit();
    server.installInitial(.server, &id);
    var buffer: [1200]u8 = undefined;
    const draft: packet.Draft = try .begin(&buffer, &.{ .initial = .{ .destination = .empty, .source = try .init(server_id) } }, .{ .value = 1, .len = .two });
    @memcpy(draft.room()[0..answer.len], answer);
    const finished = try draft.finish(answer.len, 0);
    try server.seal(&finished, .fromInt(1));
    try expect.equalSlices(u8, answer_packet, finished.bytes);

    var client: Keyring = .{};
    defer client.deinit();
    client.installInitial(.client, &id);
    const opened = (try open(&client, at(0), finished.bytes, null)).?;
    try expect.equal(@as(u62, 1), opened.number.int());
    try expect.equalSlices(u8, answer, opened.payload);
}

test "the short packet of RFC 9001 appendix A.5 is opened" {
    var keyring: Keyring = .{};
    defer keyring.deinit();
    keyring.install(.application, .read, .chacha20_poly1305_sha256, short_secret);
    var datagram = short_packet.*;
    const opened = (try open(&keyring, at(0), &datagram, .fromInt(654_360_563))).?;
    try expect.equal(@as(u62, 654_360_564), opened.number.int());
    try expect.equalSlices(u8, &.{0x01}, opened.payload);
}

test "a packet that was changed is dropped, and counted once the handshake has keys" {
    var keyring: Keyring = .{};
    defer keyring.deinit();
    keyring.install(.application, .read, .chacha20_poly1305_sha256, short_secret);
    var datagram = short_packet.*;
    datagram[20] ^= 1;
    try std.testing.expect(try open(&keyring, at(0), &datagram, .fromInt(654_360_563)) == null);
    try expect.equal(@as(u64, 1), keyring.refused);
}

/// Two ends with the same secrets, crossed.
const Ends = struct {
    a: Keyring = .{},
    b: Keyring = .{},

    fn init(ends: *Ends) void {
        ends.* = .{};
        ends.a.install(.application, .write, .aes_128_gcm_sha256, &(@as([32]u8, @splat(1))));
        ends.b.install(.application, .read, .aes_128_gcm_sha256, &(@as([32]u8, @splat(1))));
        ends.b.install(.application, .write, .aes_128_gcm_sha256, &(@as([32]u8, @splat(2))));
        ends.a.install(.application, .read, .aes_128_gcm_sha256, &(@as([32]u8, @splat(2))));
    }

    fn deinit(ends: *Ends) void {
        ends.a.deinit();
        ends.b.deinit();
    }

    /// A PING with this number.
    fn seal(from: *Keyring, buffer: []u8, number: u62) ![]u8 {
        const draft: packet.Draft = try .begin(buffer, &.{ .one_rtt = .{ .destination = .empty, .key_phase = from.phase } }, .{ .value = @intCast(number), .len = .four });
        draft.room()[0] = 0x01;
        const finished = try draft.finish(1, 0);
        try from.seal(&finished, .fromInt(number));
        return finished.bytes;
    }

    fn send(from: *Keyring, to: *Keyring, now: Instant, number: u62) !bool {
        var buffer: [64]u8 = undefined;
        return try open(to, now, try seal(from, &buffer, number), null) != null;
    }
};

test "keys change both ways, and packets of the last phase are read for a while" {
    var ends: Ends = undefined;
    ends.init();
    defer ends.deinit();
    const a = &ends.a;
    const b = &ends.b;
    try std.testing.expect(!a.canUpdate());
    var late: [64]u8 = undefined;
    const late_packet = try Ends.seal(a, &late, 0);
    try std.testing.expect(try Ends.send(a, b, at(0), 1));
    b.answered(.fromInt(1));
    a.acknowledged(.fromInt(1));
    try std.testing.expect(a.canUpdate());
    a.update();
    try expect.equal(@as(u1, 1), a.phase);
    // The peer goes along with the first packet of the new phase, in both directions.
    try std.testing.expect(try Ends.send(a, b, at(1), 2));
    try expect.equal(@as(u1, 1), b.phase);
    try std.testing.expect(try Ends.send(b, a, at(1), 0));
    // One of the last phase that was on its way is read, until its keys are gone.
    try std.testing.expect(try open(b, at(1), late_packet, .fromInt(2)) != null);
    try expect.equal(at(2), b.deadline().?);
    b.expire(at(2));
    try std.testing.expect(b.deadline() == null);
    const later_packet = try Ends.seal(b, &late, 1);
    try std.testing.expect(try open(a, at(2), later_packet, .fromInt(0)) != null);
}

test "a first change needs no ACK, and a second before the first is acknowledged is refused" {
    var ends: Ends = undefined;
    ends.init();
    defer ends.deinit();
    try std.testing.expect(try Ends.send(&ends.a, &ends.b, at(0), 0));
    // The peer changes keys at once. This end has read its packets in one go and sent no ACK yet.
    ends.a.acknowledged(.fromInt(0));
    ends.a.update();
    try std.testing.expect(try Ends.send(&ends.a, &ends.b, at(0), 1));
    try expect.equal(@as(u1, 1), ends.b.phase);
    ends.b.expire(at(9));
    // This end has not heard of the change, and yet the peer changes again.
    ends.a.acknowledged(.fromInt(1));
    ends.a.expire(at(9));
    ends.a.previous_until = null;
    ends.a.reads[(ends.a.turn + 2) % 3].is_live = false;
    ends.a.update();
    try expect.failure(error.KeyUpdateRefused, Ends.send(&ends.a, &ends.b, at(9), 2));
}

test "keys wear out: a change is due before the limit, and past it nothing is sealed" {
    var ends: Ends = undefined;
    ends.init();
    defer ends.deinit();
    const limit = 1 << 23;
    try std.testing.expect(!ends.a.isWorn());
    ends.a.sealed = limit - (limit / 8);
    try std.testing.expect(ends.a.isWorn());
    ends.a.sealed = limit;
    var buffer: [64]u8 = undefined;
    try expect.failure(error.CipherWornOut, Ends.seal(&ends.a, &buffer, 5));
    // And as many as 2^52 packets that do not open end the connection.
    ends.b.refused = (1 << 52) - 1;
    var datagram: [40]u8 = @splat(0x41);
    try expect.failure(error.CipherWornOut, open(&ends.b, at(0), &datagram, null));
}
