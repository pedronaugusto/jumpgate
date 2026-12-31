//! What every version of QUIC has in common (RFC 8999): the header's form, its version and its connection ids,
//! and the Version Negotiation packet. It is enough to find a datagram's connection and to answer a
//! version nobody here knows, whose packets are otherwise not read.
const std = @import("std");
const Cursor = @import("Cursor.zig");
const Version = @import("version.zig").Version;
const Io = std.Io;

/// The bit of the first byte that says a header is long.
pub const long_form: u8 = 0x80;

/// The most bytes a connection id has in any version.
pub const max_id_len = std.math.maxInt(u8);

/// The first packet of a datagram, as far as any version says.
pub const Packet = union(enum) {
    long: Long,
    short: Short,
};

/// A long header. The slices lie in the datagram.
pub const Long = struct {
    first: u8,
    version: Version,
    destination: []const u8,
    source: []const u8,
    /// What the version gives a meaning to, to the datagram's end.
    rest: []const u8,
};

/// A short header, which does not say how long its connection id is.
pub const Short = struct {
    first: u8,
    /// The connection id, and what the version gives a meaning to.
    rest: []const u8,

    /// The id a packet goes to, `len` being what the ids of this endpoint have.
    pub fn destination(short: Short, len: usize) Cursor.Error![]const u8 {
        var cursor: Cursor = .init(short.rest);
        return cursor.take(len);
    }
};

/// Reads the datagram's first header. `Truncated` for one that ends inside it, and for an empty datagram.
pub fn parse(datagram: []const u8) Cursor.Error!Packet {
    var cursor: Cursor = .init(datagram);
    const first = try cursor.int(u8);
    if ((first & long_form) == 0) return .{ .short = .{ .first = first, .rest = cursor.rest } };
    const version: Version = @fromBackingInt(try cursor.int(u32));
    const destination = try cursor.take(try cursor.int(u8));
    const source = try cursor.take(try cursor.int(u8));
    return .{ .long = .{ .first = first, .version = version, .destination = destination, .source = source, .rest = cursor.rest } };
}

/// The answer to a version the server does not know: the versions it does.
pub const Negotiation = struct {
    /// The source id of the packet it answers.
    destination: []const u8,
    /// The destination id of the packet it answers.
    source: []const u8,
    versions: Versions,

    /// Such a packet is passed over, as an endpoint must: it names no version, or ends inside one.
    pub const Error = error{ NoVersions, Truncated };

    /// Reads what follows a long header whose version is `.negotiation`.
    pub fn parse(long: Long) Negotiation.Error!Negotiation {
        if (long.rest.len == 0) return error.NoVersions;
        if (long.rest.len % 4 != 0) return error.Truncated;
        return .{ .destination = long.destination, .source = long.source, .versions = .{ .bytes = long.rest } };
    }
};

/// The versions a server offers, in its order.
pub const Versions = struct {
    /// Those that have not been given yet, four bytes each.
    bytes: []const u8,

    pub fn next(versions: *Versions) ?Version {
        var cursor: Cursor = .init(versions.bytes);
        const version = cursor.int(u32) catch |err| switch (err) {
            error.Truncated => return null,
        };
        versions.bytes = cursor.rest;
        return @fromBackingInt(version);
    }

    /// Whether `version` is among those not given yet.
    pub fn contains(versions: Versions, version: Version) bool {
        var left = versions;
        while (left.next()) |offered| if (offered == version) return true;
        return false;
    }
};

/// A Version Negotiation packet to send.
pub const Offer = struct {
    /// The source id of the packet it answers, which may be longer than version 1 allows.
    destination: []const u8,
    /// The destination id of the packet it answers.
    source: []const u8,
    versions: []const Version,
    /// Six bits a server sets as it likes, best at random.
    unused: u6 = 0,

    pub const Error = Io.Writer.Error || error{ ConnectionIdTooLong, NoVersions };

    /// Writes the packet, a datagram of its own.
    pub fn write(offer: Offer, w: *Io.Writer) Offer.Error!void {
        if (offer.versions.len == 0) return error.NoVersions;
        if (offer.destination.len > max_id_len or offer.source.len > max_id_len) return error.ConnectionIdTooLong;
        // 0x40 is set so that a program which tells QUIC from other protocols by that bit still does (RFC 9000 §17.2.1).
        try w.writeByte(long_form | 0x40 | @as(u8, offer.unused));
        try w.writeInt(u32, @backingInt(Version.negotiation), .big);
        for ([_][]const u8{ offer.destination, offer.source }) |id| {
            try w.writeByte(@intCast(id.len)); // safe: at most 255, checked above
            try w.writeAll(id);
        }
        for (offer.versions) |version| try w.writeInt(u32, @backingInt(version), .big);
    }
};
