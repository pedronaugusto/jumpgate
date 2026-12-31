//! What a server gives its client so that the next connection from the same address is believed at once (RFC 9000 §8.1.3):
//! one token at a time, which the caller makes, as only it knows what it will believe. It goes again until the client has it.
const std = @import("std");
const aegis = @import("aegis");
const IpAddress = std.Io.net.IpAddress;

/// The most bytes of one.
pub const max_len = 128;
/// Which of a connection's tokens it is.
pub const Number = enum(u32) { _ };

const Stage = enum {
    /// None was given yet.
    none,
    /// It is to be sent, now or once more.
    due,
    sent,
    /// The client has it.
    known,
};

bytes: aegis.bounded.Array(u8, max_len) = .init,
/// Counts them, and wraps.
number: Number = @fromBackingInt(0),
stage: Stage = .none,
/// Where the client was when it was made. Null before the first.
address: ?IpAddress = null,

const AddressToken = @This();

/// Takes the token for `address` in place of the last.
pub fn give(token: *AddressToken, address: *const IpAddress, bytes: []const u8) void {
    aegis.assert.invariant(bytes.len > 0 and bytes.len <= max_len, "a token has some bytes, and 128 at most");
    token.bytes = .init;
    token.bytes.appendSlice(bytes) catch aegis.assert.never("the length was checked");
    token.number = @fromBackingInt(@backingInt(token.number) +% 1);
    token.stage = .due;
    token.address = address.*;
}

/// What the client is to be sent. Null where it has it, or it is on its way.
pub fn due(token: *const AddressToken) ?[]const u8 {
    return if (token.stage == .due) token.bytes.constItems() else null;
}

pub fn sent(token: *AddressToken) void {
    token.stage = .sent;
}

pub fn acknowledged(token: *AddressToken, number: Number) void {
    if (token.number == number) token.stage = .known;
}

/// The packet with it was lost, or is asked about. One that was replaced is not sent again.
pub fn lost(token: *AddressToken, number: Number) void {
    if (token.number == number and token.stage == .sent) token.stage = .due;
}
