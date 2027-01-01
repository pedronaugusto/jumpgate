//! A client's first datagram, made without a client: what whoever knows the rules can send. It is sealed as RFC 9001 §5.2
//! says, with the keys of the id it goes to, and holds nothing but PADDING.
const wire = @import("../wire.zig");
const Keyring = @import("../connection/Keyring.zig");
const ConnectionId = wire.ConnectionId;

/// The bytes of a full one.
pub const len = wire.packet.min_initial_datagram;

bytes: [len]u8 = @splat(0),

const Hello = @This();

/// One to an id of twelve bytes that all are `seed`.
pub fn init(seed: u8) !Hello {
    return to(&(try ConnectionId.init(&@as([12]u8, @splat(seed)))), "");
}

/// One to `destination`, with a token.
pub fn to(destination: *const ConnectionId, token: []const u8) !Hello {
    return write(&.{ .initial = .{ .destination = destination.*, .source = try .init("client"), .token = token } });
}

/// What the client of `init` sends next: it is there, and says nothing yet.
pub fn again(seed: u8, number: u62) !Hello {
    const destination: ConnectionId = try .init(&@as([12]u8, @splat(seed)));
    return writeNumbered(&.{ .initial = .{ .destination = destination, .source = try .init("client"), .token = "" } }, .fromInt(number));
}

/// A full datagram with one packet. Any but an Initial packet is not sealed.
pub fn write(header: *const wire.packet.Header) !Hello {
    return writeNumbered(header, .fromInt(0));
}

fn writeNumbered(header: *const wire.packet.Header, number: wire.PacketNumber) !Hello {
    var hello: Hello = .{};
    const draft: wire.packet.Draft = try .begin(&hello.bytes, header, try wire.packet_number.truncate(number, null));
    const finished = try draft.finish(0, hello.bytes.len);
    if (header.* != .initial) return hello;
    var keyring: Keyring = .{};
    defer keyring.deinit();
    keyring.installInitial(.client, header.initial.version, &header.initial.destination);
    try keyring.seal(&finished, number);
    return hello;
}
