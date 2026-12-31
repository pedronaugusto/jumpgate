//! The connection ids this end hands out: 8 bytes, the first of which is the number of the endpoint, the others random.
//! Whoever spreads a port's datagrams over several endpoints, the kernel or an endpoint that got one of another's, reads
//! the number where every version has the id.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const ConnectionId = wire.ConnectionId;

/// The bytes of an id. A short header does not say it, so all have as many.
pub const len = 8;

/// A new id for a connection of the endpoint `number`.
pub fn make(random: std.Random, number: u8) ConnectionId {
    var bytes: [len]u8 = undefined;
    random.bytes(bytes[1..]);
    bytes[0] = number;
    return ConnectionId.init(&bytes) catch aegis.assert.never("eight bytes are not too many");
}

/// Where the number is in a datagram, by the version-independent properties (RFC 8999 §5): in a short header, and in a long
/// one, whose id is as long as the byte before says.
pub const at_in_short = 1;
pub const at_in_long = 6;

/// The number of the endpoint that made `id`, if one of ours did. A client's own first id may look like one: it then goes
/// where the number says, each time.
pub fn endpointOf(id: *const ConnectionId) ?u8 {
    return if (id.len() == len) id.slice()[0] else null;
}
