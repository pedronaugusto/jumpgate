//! What makes the reset tokens and seals the address tokens of a server. All of it comes from one secret of 32 bytes: a
//! server that keeps the secret over a restart can still tell its peers that their connections are gone, and endpoints
//! that share a port share it.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;

/// The bytes of the secret, and of each key made from it.
pub const secret_len = Hmac.key_length;

/// Private: a key for each use, so that no two uses share one.
reset: aegis.Secret([secret_len]u8),
tokens: aegis.Secret([secret_len]u8),

const Keys = @This();

/// Makes the keys in place. `secret` is random and known to nobody else; the caller's copy is the caller's to erase.
pub fn init(keys: *Keys, secret: *const [secret_len]u8) void {
    keys.* = .{ .reset = .init(@splat(0)), .tokens = .init(@splat(0)) };
    Hmac.create(keys.reset.exposeMut(), "jumpgate stateless reset", secret);
    Hmac.create(keys.tokens.exposeMut(), "jumpgate address token", secret);
}

/// Erases them.
pub fn deinit(keys: *Keys) void {
    keys.reset.deinit();
    keys.tokens.deinit();
}

/// The token that ends the connection `id` belongs to (RFC 9000 §10.3.2). It is the same each time it is made.
pub fn resetToken(keys: *const Keys, id: *const wire.ConnectionId) wire.ResetToken {
    var mac: [Hmac.mac_length]u8 = undefined;
    defer aegis.secret.wipe(&mac);
    Hmac.create(&mac, id.slice(), keys.reset.expose());
    return .{ .bytes = mac[0..wire.ResetToken.len].* };
}

/// The key `Token` seals with. Lent.
pub fn forTokens(keys: *const Keys) *const [secret_len]u8 {
    return keys.tokens.expose();
}
