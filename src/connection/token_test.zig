//! What a server gives its client for the next connection (RFC 9000 §8.1.3), and what becomes of it.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const AddressToken = @import("AddressToken.zig");
const Connection = @import("Connection.zig");
const State = @import("State.zig");
const Pair = @import("../testing/Pair.zig");
const IpAddress = std.Io.net.IpAddress;

/// The client's machine, behind another port of its router, and somewhere else.
const next_door: IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 50_001 } };
const elsewhere: IpAddress = .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 61_000 } };

test "a client has one token of its server's, also where the packet with it is lost, and hears of it once" {
    for ([_]bool{ false, true }) |is_lost| {
        var pair: Pair = undefined;
        try pair.init(.{});
        defer pair.deinit();
        try std.testing.expect(!pair.server.wantsToken());
        try pair.handshake();
        try pair.pass(.literal("1s"));
        try std.testing.expect(!pair.client.wantsToken() and pair.client.newToken() == null);
        try std.testing.expect(pair.server.wantsToken());
        pair.server.giveToken("for the next time");
        try std.testing.expect(!pair.server.wantsToken());
        try pair.pump();
        if (is_lost) pair.loseTo(.client);
        try pair.pass(.literal("3s"));
        try std.testing.expect(pair.heard(.client, .token) != null);
        try std.testing.expect(pair.heard(.client, .token) == null);
        try expect.equalSlices(u8, "for the next time", pair.client.newToken().?);
        try std.testing.expect(pair.server.state.address_token.stage == .known);
        // The same one again is no news.
        try pair.say(.server, &.{.{ .new_token = "for the next time" }});
        try std.testing.expect(pair.heard(.client, .token) == null);
        // Another is.
        try pair.say(.server, &.{.{ .new_token = "a newer one" }});
        try std.testing.expect(pair.heard(.client, .token) != null);
        try expect.equalSlices(u8, "a newer one", pair.client.newToken().?);
    }
}

test "a client that is proven to be elsewhere is to have another token, and one behind another port is not" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    try pair.handshake();
    pair.server.giveToken("for here");
    try pair.pass(.literal("1s"));
    for ([_]IpAddress{ next_door, elsewhere }, [_]bool{ false, true }) |address, is_wanted| {
        pair.addresses.set(.client, address);
        try pair.client.sendDatagram(pair.now, "from there", .{});
        while (!pair.server.peerAddress().eql(&address)) try pair.step();
        // Not before it is proven.
        if (!pair.server.state.path.is_validated) try std.testing.expect(!pair.server.wantsToken());
        try pair.pass(.literal("1s"));
        try std.testing.expect(pair.server.state.path.is_validated);
        try expect.equal(is_wanted, pair.server.wantsToken());
    }
}

test "a token that was replaced is not sent again" {
    var token: AddressToken = .{};
    try std.testing.expect(token.due() == null);
    token.give(&elsewhere, "the first");
    const first = token.number;
    token.sent();
    try std.testing.expect(token.due() == null);
    token.give(&next_door, "the second");
    token.sent();
    token.lost(first);
    try std.testing.expect(token.due() == null);
    token.acknowledged(first);
    token.lost(token.number);
    try expect.equalSlices(u8, "the second", token.due().?);
    token.sent();
    token.acknowledged(token.number);
    // An acknowledged one is not lost by a probe that asks for it.
    token.lost(token.number);
    try std.testing.expect(token.due() == null);
}

/// The token in the first packet the client sends now.
fn tokenOf(pair: *Pair, buffer: *[Connection.max_datagram_size]u8) ![]const u8 {
    const outgoing = pair.client.send(pair.now, buffer) orelse return error.NothingSent;
    var packets: wire.packet.Packets = .init(outgoing.bytes, .literal(0));
    return (try packets.next()).?.sealed.token;
}

test "a client's first packets bring the token of an earlier connection, and a Retry's takes its place" {
    var pair: Pair = undefined;
    const retry_id = Pair.id("retry id");
    try pair.init(.{ .token = "from last time", .retry = retry_id });
    defer pair.deinit();
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    try expect.equalSlices(u8, "from last time", try tokenOf(&pair, &buffer));
    // What it brought is not what it was given.
    try std.testing.expect(pair.client.newToken() == null);
    var answer: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&answer);
    const header: wire.packet.RetryHeader = .{ .destination = Pair.client_id, .source = retry_id, .token = "come again" };
    try header.write(&w);
    const tag = try cloak.tls.quic.retry.tag(.v1, Pair.original.slice(), w.buffered());
    try w.writeAll(&tag);
    pair.bring(.client, w.buffered());
    try expect.equalSlices(u8, "come again", try tokenOf(&pair, &buffer));
    try pair.pass(.literal("3s"));
    try pair.handshake();
}

test "a token as long as may be goes with the hello, one that is longer is not taken from either side" {
    var pair: Pair = undefined;
    const longest: [State.max_token]u8 = @splat(0x54);
    const longer: [State.max_token + 1]u8 = @splat(0x54);
    try expect.failure(error.InvalidOptions, pair.init(.{ .token = &longer }));
    try pair.init(.{ .token = &longest });
    defer pair.deinit();
    try pair.handshake();
    try pair.say(.server, &.{.{ .new_token = &longer }});
    try std.testing.expect(pair.client.newToken() == null and !pair.client.isOver());
    try pair.say(.server, &.{.{ .new_token = &longest }});
    try expect.equalSlices(u8, &longest, pair.client.newToken().?);
}
