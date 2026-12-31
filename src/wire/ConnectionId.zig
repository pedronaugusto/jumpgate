//! A connection id of QUIC version 1: 0 to 20 bytes, held by value, so it outlives the datagram it came in. The
//! ids of other versions may have 255; `invariant` gives those as they lie in the datagram.
const std = @import("std");
const aegis = @import("aegis");

/// The most bytes an id has in version 1 (RFC 9000 §17.2).
pub const max_len = 20;

/// How many bytes an id has.
pub const Len = aegis.int.Ranged(u8, 0, max_len);

/// More than 20 bytes.
pub const Error = error{ConnectionIdTooLong};

/// Private: use `init` and `slice`. The bytes past `used` are zero, so equal ids are equal as values.
storage: [max_len]u8,
/// Private: use `len`.
used: Len,

const ConnectionId = @This();

/// The id of no bytes.
pub const empty: ConnectionId = .{ .storage = @splat(0), .used = .literal(0) };

/// A copy of `bytes`.
pub fn init(bytes: []const u8) Error!ConnectionId {
    if (bytes.len > max_len) return error.ConnectionIdTooLong;
    var id = empty;
    id.used = .clamp(bytes.len);
    @memcpy(id.storage[0..bytes.len], bytes);
    return id;
}

/// The id's bytes, for as long as `id` stays where it is.
pub fn slice(id: *const ConnectionId) []const u8 {
    return id.storage[0..id.len()];
}

pub fn len(id: *const ConnectionId) usize {
    return id.used.widen(usize);
}

pub fn eql(id: *const ConnectionId, other: *const ConnectionId) bool {
    return std.mem.eql(u8, id.slice(), other.slice());
}
