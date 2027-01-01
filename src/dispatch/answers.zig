//! The datagrams a server sends that belong to no connection. Each answers one that came and is not larger, so that nobody
//! can have more sent to somebody else than it sends itself.
const std = @import("std");
const aegis = @import("aegis");
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const Keyring = @import("../connection/Keyring.zig");
const ConnectionId = wire.ConnectionId;
const Writer = std.Io.Writer;

/// Room for the longest of them: a Version Negotiation packet with two ids of 255 bytes.
pub const max_len = 600;
/// The words a refusal carries at most.
pub const max_reason = 128;

/// The least a stateless reset has, and the most this end gives one (RFC 9000 §10.3).
const least_reset = 5 + wire.ResetToken.len;
const most_reset = 42;

const never_full = "an answer has room for the longest";

/// A Retry with its tag: the client is to come again, to `header.source`, with this token. `original` is the id its packet
/// went to.
pub fn retry(buffer: *[max_len]u8, header: *const wire.packet.RetryHeader, original: *const ConnectionId) []u8 {
    var w: Writer = .fixed(buffer);
    header.write(&w) catch aegis.assert.never(never_full);
    const tag = cloak.tls.quic.retry.tag(Keyring.ciphersOf(header.version), original.slice(), w.buffered()) catch |err| switch (err) {
        error.InvalidConnectionId => aegis.assert.never("an id has 20 bytes at most in both versions"),
    };
    w.writeAll(&tag) catch aegis.assert.never(never_full);
    return w.buffered();
}

/// The versions this end speaks, all of them (RFC 9368 §2.1), for a packet of another.
pub fn negotiation(buffer: *[max_len]u8, spoken: *const wire.VersionOrder, packet: *const wire.invariant.Long, random: std.Random) []u8 {
    var versions: [wire.VersionOrder.max]wire.Version = undefined;
    for (spoken.slice(), versions[0..spoken.len]) |version, *number| number.* = version.number();
    var w: Writer = .fixed(buffer);
    const offer: wire.invariant.Offer = .{ .destination = packet.source, .source = packet.destination, .versions = versions[0..spoken.len], .unused = random.int(u6) };
    offer.write(&w) catch aegis.assert.never(never_full);
    return w.buffered();
}

/// A stateless reset for a 1-RTT packet to an id nobody has any more. It looks like any other packet and is shorter than
/// the one it answers, so that two ends that forgot each other do not go on for ever. Null where that one is too short.
pub fn reset(buffer: *[max_len]u8, answered_len: usize, token: *const wire.ResetToken, random: std.Random) ?[]u8 {
    if (answered_len <= least_reset) return null;
    const len = @min(answered_len - 1, most_reset);
    const datagram = buffer[0..len];
    random.bytes(datagram);
    datagram[0] = 0x40 | (datagram[0] & 0x3f);
    datagram[len - wire.ResetToken.len ..][0..wire.ResetToken.len].* = token.bytes;
    return datagram;
}

/// A CONNECTION_CLOSE to a client whose first packet, of `version`, went to `destination`: no connection begins.
pub fn refusal(buffer: *[max_len]u8, version: wire.SpokenVersion, client: *const ConnectionId, destination: *const ConnectionId, code: wire.Code, reason: []const u8) []u8 {
    var keyring: Keyring = .{};
    defer keyring.deinit();
    keyring.installInitial(.server, version, destination);
    const header: wire.packet.Header = .{ .initial = .{ .version = version, .destination = client.*, .source = destination.* } };
    const number: wire.PacketNumber = .fromInt(0);
    const truncated = wire.packet_number.truncate(number, null) catch aegis.assert.never("the first number is near");
    const draft = wire.packet.Draft.begin(buffer, &header, truncated) catch aegis.assert.never(never_full);
    var w: Writer = .fixed(draft.room());
    const frame: wire.Frame = .{ .connection_close = .{ .cause = .{ .transport = .{ .code = code } }, .reason = reason[0..@min(reason.len, max_reason)] } };
    frame.write(&w) catch aegis.assert.never(never_full);
    const finished = draft.finish(w.end, 0) catch aegis.assert.never("the frame was written into the draft's own room");
    keyring.seal(&finished, number) catch aegis.assert.never("it is the first packet of its key");
    return finished.bytes;
}
