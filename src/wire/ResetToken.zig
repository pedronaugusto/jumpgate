//! A stateless reset token (RFC 9000 §10.3): whoever sends it ends the connection its id belongs to. Compare one
//! by `matches`, which takes the same time wherever two tokens differ.
const aegis = @import("aegis");

/// The bytes of a token.
pub const len = 16;

bytes: [len]u8,

const ResetToken = @This();

/// Whether the last 16 bytes of a datagram, or another token's, are this token.
pub fn matches(token: *const ResetToken, bytes: *const [len]u8) bool {
    return aegis.secret.equal(len, &token.bytes, bytes).declassify("whether a datagram is a stateless reset shows in what is done with it");
}
