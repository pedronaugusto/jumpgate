//! QUIC's versions (RFC 9000 §15), and those this package speaks: 1 (RFC 9000) and 2 (RFC 9369). Version 2 is version 1
//! with other numbers in its long headers and other constants in its keys, so a connection of one can go over to the
//! other while its handshake lasts (RFC 9368 §2.3).
const std = @import("std");

/// The version field of a long header.
pub const Version = enum(u32) {
    /// No version: the mark of a Version Negotiation packet.
    negotiation = 0,
    /// RFC 9000.
    v1 = 1,
    /// RFC 9369.
    v2 = 0x6b33_43cf,
    _,

    /// Whether the number is one of those kept to exercise version negotiation, 0x?a?a?a?a: never a real version,
    /// so one in a server's list is passed over.
    pub fn isReserved(version: Version) bool {
        return (@backingInt(version) & 0x0f0f_0f0f) == 0x0a0a_0a0a;
    }

    /// The same version as one this package speaks; null for every other.
    pub fn spoken(version: Version) ?Spoken {
        return switch (version) {
            .v1 => .v1,
            .v2 => .v2,
            .negotiation, _ => null,
        };
    }
};

/// A version this package speaks.
pub const Spoken = enum {
    /// RFC 9000.
    v1,
    /// RFC 9369.
    v2,

    /// Its number in a header.
    pub fn number(version: Spoken) Version {
        return switch (version) {
            .v1 => .v1,
            .v2 => .v2,
        };
    }
};

/// Versions an endpoint speaks, each once, the one it likes best first. At least one, but for a list a peer sent.
pub const Order = struct {
    /// The first `len` of them are in the list, the rest mean nothing.
    items: [max]Spoken = @splat(.v1),
    len: usize = 0,

    /// As many as there are.
    pub const max = std.enums.values(Spoken).len;

    /// Both versions, 1 first. Version 2 is not there to take the place of version 1, can do nothing that it cannot, and a
    /// first packet is to be in the version the server most probably reads (RFC 9369 §4 and §6, RFC 9368 §2.5).
    pub const default: Order = .{ .items = .{ .v1, .v2 }, .len = 2 };

    pub const InitError = error{
        /// An endpoint that speaks no version.
        NoVersions,
        RepeatedVersion,
    };

    pub fn init(versions: []const Spoken) InitError!Order {
        if (versions.len == 0) return error.NoVersions;
        var order: Order = .{};
        for (versions) |version| if (!order.add(version)) return error.RepeatedVersion;
        return order;
    }

    /// Puts `version` last. False for one that is there already.
    pub fn add(order: *Order, version: Spoken) bool {
        // As many places as versions: one that is not there yet has a place.
        if (order.contains(version)) return false;
        order.items[order.len] = version;
        order.len += 1;
        return true;
    }

    pub fn slice(order: *const Order) []const Spoken {
        return order.items[0..order.len];
    }

    pub fn contains(order: *const Order, version: Spoken) bool {
        return std.mem.findScalar(Spoken, order.slice(), version) != null;
    }

    /// The one of these that comes first in this order and is in `offered` too; null where they have none in common.
    pub fn choose(order: *const Order, offered: *const Order) ?Spoken {
        for (order.slice()) |version| if (offered.contains(version)) return version;
        return null;
    }
};
