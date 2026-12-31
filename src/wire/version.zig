//! QUIC's versions (RFC 9000 §15).

/// The version field of a long header.
pub const Version = enum(u32) {
    /// No version: the mark of a Version Negotiation packet.
    negotiation = 0,
    /// RFC 9000.
    v1 = 1,
    _,

    /// Whether the number is one of those kept to exercise version negotiation, 0x?a?a?a?a: never a real version,
    /// so one in a server's list is passed over.
    pub fn isReserved(version: Version) bool {
        return (@backingInt(version) & 0x0f0f_0f0f) == 0x0a0a_0a0a;
    }
};
