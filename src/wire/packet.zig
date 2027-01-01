//! Packets of QUIC versions 1 (RFC 9000 §17) and 2 (RFC 9369 §3.2) in a datagram's bytes: read as far as they can be
//! before their header's protection is taken off, and after; and written, with a place kept for what comes last.
//! The keys are the caller's. Here is where the bytes they work on lie.
//!
//! A packet is read in place: `Packets` gives a `Sealed`, whose `sample` makes a mask, `unmask` takes it off and
//! gives an `Unmasked`, whose `payload` is opened with its `header` as the associated data.
const std = @import("std");
const varint = @import("varint.zig");
const Cursor = @import("Cursor.zig");
const Code = @import("code.zig").Code;
const Spoken = @import("version.zig").Spoken;
const ConnectionId = @import("ConnectionId.zig");
const packet_number = @import("packet/number.zig");
const invariant = @import("invariant.zig");
const Io = std.Io;

/// The bytes a packet's seal adds to its payload, the same for every cipher of both versions (RFC 9001 §5.3).
pub const tag_len = 16;
/// The bytes of a sealed payload that a header's mask is made from (RFC 9001 §5.4.2).
pub const sample_len = 16;
/// The bytes of a mask: one for the first byte, four for the packet number (RFC 9001 §5.4.1).
pub const mask_len = 5;
/// The least a client's datagram with an Initial packet has, and any path has to carry (RFC 9000 §14).
pub const min_initial_datagram = 1200;

/// The most bytes of a packet number: a sample is taken past them, whatever the number has.
const max_number_len = 4;
/// Set in the first byte of every packet of both versions.
const fixed_bit: u8 = 0x40;

/// The packets that carry frames.
pub const Type = enum(u3) {
    initial = 0,
    zero_rtt = 1,
    handshake = 2,
    /// The one with a short header.
    one_rtt = 4,

    /// The space its number counts in.
    pub fn space(kind: Type) packet_number.Space {
        return switch (kind) {
            .initial => .initial,
            .handshake => .handshake,
            .zero_rtt, .one_rtt => .application,
        };
    }

    /// The bits of the first byte that are protected.
    fn protectedBits(kind: Type) u8 {
        return if (kind == .one_rtt) 0x1f else 0x0f;
    }

    /// The bits of the first byte that are 0 before protection.
    fn reservedBits(kind: Type) u8 {
        return if (kind == .one_rtt) 0x18 else 0x0c;
    }
};

/// Whether a datagram begins with a packet of early data, by its first byte and its version, which must be one spoken
/// here. Such a datagram may be smaller than the one a client's first packet comes in.
pub fn beginsEarly(datagram: []const u8) bool {
    const long = switch (invariant.parse(datagram) catch return false) {
        .long => |long| long,
        .short => return false,
    };
    const version = long.version.spoken() orelse return false;
    return LongType.of(version, long.first) == .zero_rtt;
}

/// What the two bits of a long header say that give its type. Version 2 has other numbers for the same types
/// (RFC 9369 §3.2), so that nobody takes those of version 1 for fixed.
const LongType = enum(u2) {
    initial,
    zero_rtt,
    handshake,
    retry,

    /// What the first byte says in a packet of `version`.
    fn of(version: Spoken, first: u8) LongType {
        const bits: u2 = @truncate(first >> 4);
        return switch (version) {
            .v1 => @fromBackingInt(bits),
            // Version 2's are one higher, and Retry, the last, is 0.
            .v2 => @fromBackingInt(bits -% 1),
        };
    }

    /// The bits that say it in a packet of `version`.
    fn number(kind: LongType, version: Spoken) u2 {
        return switch (version) {
            .v1 => @backingInt(kind),
            .v2 => @backingInt(kind) +% 1,
        };
    }
};

/// One packet of a datagram.
pub const Packet = union(enum) {
    sealed: Sealed,
    retry: Retry,
    /// A datagram's only packet, version 0.
    negotiation: invariant.Negotiation,
    /// A packet of a version this package does not read, with the rest of its datagram.
    unsupported: invariant.Long,
};

/// Why a packet is dropped. None of these closes a connection: nothing here is authenticated yet, so anyone may have
/// sent it.
pub const Error = error{
    /// The packet ends before its fields do, or its length runs past the datagram.
    Truncated,
    /// The bit is 0 that every packet of both versions has set.
    NoFixedBit,
    /// Too short for the sample its header's mask is made from.
    NoSample,
    /// A packet after the first, to another id than the first (§12.2).
    OtherDestination,
    /// A Retry without a token.
    EmptyRetryToken,
    /// A Version Negotiation packet that names none.
    NoVersions,
} || ConnectionId.Error;

/// The packets of one datagram, first to last. A packet that cannot be read is an error, and the next call goes on
/// after it where its length was known; otherwise the datagram is over.
pub const Packets = struct {
    /// What has not been read yet.
    rest: []u8,
    /// What the ids this endpoint hands out have, as a short header does not say it.
    short_id_len: ConnectionId.Len,
    /// Where the first packet went.
    destination: ?ConnectionId = null,

    /// `datagram` is written to when a header's protection is taken off and its payload is opened.
    pub fn init(datagram: []u8, short_id_len: ConnectionId.Len) Packets {
        return .{ .rest = datagram, .short_id_len = short_id_len };
    }

    pub fn next(packets: *Packets) Error!?Packet {
        const bytes = packets.rest;
        if (bytes.len == 0) return null;
        // Until a length says otherwise the packet has the whole of the rest.
        packets.rest = bytes[bytes.len..];
        const long = switch (try invariant.parse(bytes)) {
            .long => |long| long,
            .short => |short| return .{ .sealed = try packets.nextShort(bytes, short) },
        };
        if (long.version == .negotiation) return .{ .negotiation = try .parse(long) };
        const version = long.version.spoken() orelse return .{ .unsupported = long };
        if ((long.first & fixed_bit) == 0) return error.NoFixedBit;
        const kind: Type = switch (LongType.of(version, long.first)) {
            .initial => .initial,
            .zero_rtt => .zero_rtt,
            .handshake => .handshake,
            .retry => return .{ .retry = try .parse(bytes, long, version) },
        };
        return .{ .sealed = try packets.nextLong(bytes, long, version, kind) };
    }

    fn nextLong(packets: *Packets, bytes: []u8, long: invariant.Long, version: Spoken, kind: Type) Error!Sealed {
        const destination: ConnectionId = try .init(long.destination);
        const source: ConnectionId = try .init(long.source);
        var cursor: Cursor = .init(long.rest);
        const token: []const u8 = if (kind == .initial) try cursor.prefixed() else "";
        const length = (try cursor.takeCounted(try cursor.number())).len;
        const end = bytes.len - cursor.rest.len;
        packets.rest = bytes[end..];
        try packets.goesWithFirst(&destination);
        if (length < max_number_len + sample_len) return error.NoSample;
        return .{ .type = kind, .version = version, .destination = destination, .source = source, .token = token, .bytes = bytes[0..end], .number_at = end - length };
    }

    fn nextShort(packets: *Packets, bytes: []u8, short: invariant.Short) Error!Sealed {
        if ((short.first & fixed_bit) == 0) return error.NoFixedBit;
        const destination: ConnectionId = try .init(try short.destination(packets.short_id_len.widen(usize)));
        try packets.goesWithFirst(&destination);
        const number_at = 1 + destination.len();
        if (bytes.len - number_at < max_number_len + sample_len) return error.NoSample;
        return .{ .type = .one_rtt, .version = null, .destination = destination, .source = .empty, .token = "", .bytes = bytes, .number_at = number_at };
    }

    fn goesWithFirst(packets: *Packets, destination: *const ConnectionId) error{OtherDestination}!void {
        if (packets.destination) |*first| {
            if (!first.eql(destination)) return error.OtherDestination;
        } else packets.destination = destination.*;
    }
};

/// A packet as it came: its header still protected, its payload still sealed.
pub const Sealed = struct {
    type: Type,
    /// The version of a long header. A 1-RTT packet does not say it: null.
    version: ?Spoken,
    destination: ConnectionId,
    /// Empty in a 1-RTT packet, which does not give one.
    source: ConnectionId,
    /// An Initial packet's token, empty where it has none and in every other packet. A client that gets one drops the
    /// packet: a server sends none.
    token: []const u8,
    /// The whole packet, and nothing of the next.
    bytes: []u8,
    /// Where the packet number begins.
    number_at: usize,

    /// What the mask is made from.
    pub fn sample(sealed: *const Sealed) *const [sample_len]u8 {
        return sampleAt(sealed.bytes, sealed.number_at);
    }

    /// Takes the header's protection off, in place, once. That proves nothing yet: a packet somebody made up unmasks to
    /// something too, and is found out when its payload does not open.
    pub fn unmask(sealed: *const Sealed, mask: *const [mask_len]u8) Unmasked {
        sealed.bytes[0] ^= mask[0] & sealed.type.protectedBits();
        const first = sealed.bytes[0];
        const len: packet_number.Len = @fromBackingInt(@as(u2, @truncate(first))); // safe: the two bits that say it
        const number = sealed.bytes[sealed.number_at..][0..len.bytes()];
        xorNumber(number, mask);
        var value: u32 = 0;
        for (number) |byte| value = (value << 8) | byte;
        const payload_at = sealed.number_at + number.len;
        return .{
            .type = sealed.type,
            .first = first,
            .number = .{ .value = value, .len = len },
            .header = sealed.bytes[0..payload_at],
            .payload = sealed.bytes[payload_at..],
        };
    }
};

/// A packet whose header can be read.
pub const Unmasked = struct {
    type: Type,
    first: u8,
    /// The number's last bytes; `packet_number.restore` gives the whole.
    number: packet_number.Truncated,
    /// The associated data of the payload's seal.
    header: []const u8,
    /// The sealed payload, its tag at the end: at least 16 bytes.
    payload: []u8,

    /// Which of two sets of keys a 1-RTT packet is sealed with (RFC 9001 §6).
    pub fn keyPhase(unmasked: *const Unmasked) u1 {
        return @truncate(unmasked.first >> 2);
    }

    /// The latency spin bit of a 1-RTT packet (§17.4). It is not protected.
    pub fn spin(unmasked: *const Unmasked) bool {
        return (unmasked.first & 0x20) != 0;
    }

    /// Asked after the payload has opened, never before: a packet dropped sooner tells whoever sent it about the
    /// header's keys (RFC 9001 §9.5). Refused, it closes the connection with `ReservedError`'s code.
    pub fn checkReserved(unmasked: *const Unmasked) ReservedError!void {
        if ((unmasked.first & unmasked.type.reservedBits()) != 0) return error.ReservedBits;
    }
};

/// A packet that opened has a bit set that has to be 0.
pub const ReservedError = error{ReservedBits};

/// The code a connection closes with for an error of `Unmasked.checkReserved`.
pub fn codeOf(err: ReservedError) Code {
    return switch (err) {
        error.ReservedBits => .protocol_violation,
    };
}

/// A server's answer that asks the client to come again with a token (§17.2.5).
pub const Retry = struct {
    version: Spoken,
    destination: ConnectionId,
    source: ConnectionId,
    token: []const u8,
    /// The packet without its tag, which the tag covers after the id the client first sent to: `writeRetryPrefix`.
    covered: []const u8,
    tag: *const [tag_len]u8,

    fn parse(bytes: []const u8, long: invariant.Long, version: Spoken) Error!Retry {
        if (long.rest.len < tag_len) return error.Truncated;
        const token = long.rest[0 .. long.rest.len - tag_len];
        if (token.len == 0) return error.EmptyRetryToken;
        return .{
            .version = version,
            .destination = try .init(long.destination),
            .source = try .init(long.source),
            .token = token,
            .covered = bytes[0 .. bytes.len - tag_len],
            .tag = bytes[bytes.len - tag_len ..][0..tag_len],
        };
    }
};

/// A Retry packet to send, without its tag.
pub const RetryHeader = struct {
    /// The one of the packet it answers.
    version: Spoken = .v1,
    /// The client's id.
    destination: ConnectionId,
    /// The id the client is to send to from now on, not the one it sent to.
    source: ConnectionId,
    /// Not empty.
    token: []const u8,
    /// Four bits a server sets as it likes.
    unused: u4 = 0,

    /// Writes the packet up to its tag. The 16 bytes of the tag follow it, and the datagram ends there.
    pub fn write(header: RetryHeader, w: *Io.Writer) (Io.Writer.Error || error{EmptyRetryToken})!void {
        if (header.token.len == 0) return error.EmptyRetryToken;
        try writeLong(w, header.version, .retry, header.unused, &header.destination, &header.source);
        try w.writeAll(header.token);
    }
};

/// Writes what a Retry's tag covers before the packet itself: the id the client sent its first Initial packet to
/// (RFC 9001 §5.8). It is never sent.
pub fn writeRetryPrefix(w: *Io.Writer, original: *const ConnectionId) Io.Writer.Error!void {
    try writeId(w, original);
}

/// The header of a packet to write. A long one is of version 1 where nothing else is said.
pub const Header = union(Type) {
    initial: Initial,
    zero_rtt: Ids,
    handshake: Ids,
    one_rtt: OneRtt,

    pub const Ids = struct { version: Spoken = .v1, destination: ConnectionId, source: ConnectionId };

    pub const Initial = struct {
        version: Spoken = .v1,
        destination: ConnectionId,
        source: ConnectionId,
        /// What a Retry or an earlier connection gave the client. A server sends none.
        token: []const u8 = "",
    };

    pub const OneRtt = struct { destination: ConnectionId, key_phase: u1 = 0, spin: bool = false };

    /// Writes the header up to where a long one has its length.
    fn write(header: *const Header, w: *Io.Writer, number_len: packet_number.Len) Io.Writer.Error!void {
        const low: u4 = @backingInt(number_len);
        switch (header.*) {
            .initial => |*initial| {
                try writeLong(w, initial.version, .initial, low, &initial.destination, &initial.source);
                try varint.write(w, @intCast(initial.token.len)); // safe: no slice has 2^62 bytes
                try w.writeAll(initial.token);
            },
            .zero_rtt => |*ids| try writeLong(w, ids.version, .zero_rtt, low, &ids.destination, &ids.source),
            .handshake => |*ids| try writeLong(w, ids.version, .handshake, low, &ids.destination, &ids.source),
            .one_rtt => |*short| {
                const spin: u8 = if (short.spin) 0x20 else 0;
                try w.writeByte(fixed_bit | spin | (@as(u8, short.key_phase) << 2) | low);
                try w.writeAll(short.destination.slice());
            },
        }
    }
};

/// The part of a long header every packet has.
fn writeLong(w: *Io.Writer, version: Spoken, kind: LongType, low: u4, destination: *const ConnectionId, source: *const ConnectionId) Io.Writer.Error!void {
    try w.writeByte(invariant.long_form | fixed_bit | (@as(u8, kind.number(version)) << 4) | low);
    try w.writeInt(u32, @backingInt(version.number()), .big);
    try writeId(w, destination);
    try writeId(w, source);
}

fn writeId(w: *Io.Writer, id: *const ConnectionId) Io.Writer.Error!void {
    try w.writeByte(@intCast(id.len())); // safe: at most 20
    try w.writeAll(id.slice());
}

/// A packet being written: `begin`, frames into `room`, `finish`, then the caller seals and masks it. The next
/// packet of the datagram begins where this one's bytes end.
pub const Draft = struct {
    type: Type,
    buffer: []u8,
    /// Where a long header has its length, and in how many bytes. A short one has none: `length_at` is `number_at`.
    length_at: usize,
    length_len: varint.Len,
    number_at: usize,
    payload_at: usize,

    /// The buffer is too small for the packet.
    pub const Error = error{NoSpaceLeft};

    /// Writes the header at the front of `buffer`, which is what is left of the datagram and the most the packet can
    /// take. A long header's length has 2 bytes, or 4 in a buffer of more than 16,383.
    pub fn begin(buffer: []u8, header: *const Header, number: packet_number.Truncated) Draft.Error!Draft {
        var w: Io.Writer = .fixed(buffer);
        header.write(&w, number.len) catch |err| switch (err) {
            error.WriteFailed => return error.NoSpaceLeft,
        };
        const kind = std.meta.activeTag(header.*);
        const length_at = w.end;
        const length_len: varint.Len = if (buffer.len > std.math.maxInt(u14)) .four else .two;
        const number_at = if (kind == .one_rtt) length_at else length_at + length_len.bytes();
        // Room for the least packet there is, so that `finish` has a sample to leave.
        if (buffer.len < number_at + max_number_len + tag_len) return error.NoSpaceLeft;
        const number_bytes = buffer[number_at..][0..number.len.bytes()];
        for (number_bytes, 0..) |*byte, i| byte.* = @truncate(number.value >> @intCast(8 * (number_bytes.len - 1 - i))); // safe: a shift of at most 24
        return .{
            .type = kind,
            .buffer = buffer,
            .length_at = length_at,
            .length_len = length_len,
            .number_at = number_at,
            .payload_at = number_at + number_bytes.len,
        };
    }

    /// Where the frames go. The place of the tag is not in it.
    pub fn room(draft: *const Draft) []u8 {
        return draft.buffer[draft.payload_at .. draft.buffer.len - tag_len];
    }

    /// Ends the packet after the first `written` bytes of `room`, and writes a long header's length. PADDING frames fill
    /// it up to `least` bytes in all, tag included, and to as many as a sample needs. They go before the frames, which
    /// move back by them: a STREAM or DATAGRAM frame without a length has all that follows it as its data, so what
    /// stood behind one would be read as that. Called once: the frames are not where they were written.
    pub fn finish(draft: *const Draft, written: usize, least: usize) Draft.Error!Finished {
        const space = draft.room();
        const number_len = draft.payload_at - draft.number_at;
        const payload_len = @max(written, max_number_len - number_len, least -| (draft.payload_at + tag_len));
        if (payload_len > space.len) return error.NoSpaceLeft;
        const padding = payload_len - written;
        if (padding > 0) {
            @memmove(space[padding..][0..written], space[0..written]);
            @memset(space[0..padding], 0);
        }
        const end = draft.payload_at + payload_len + tag_len;
        if (draft.type != .one_rtt) {
            var length: [varint.max_len]u8 = undefined;
            const encoded = varint.encode(&length, @intCast(end - draft.number_at), draft.length_len) catch |err| switch (err) { // safe: no slice has 2^62 bytes
                error.ValueTooLarge => return error.NoSpaceLeft,
            };
            @memcpy(draft.buffer[draft.length_at..][0..encoded.len], encoded);
        }
        return .{ .type = draft.type, .bytes = draft.buffer[0..end], .number_at = draft.number_at, .payload_at = draft.payload_at };
    }
};

/// A packet whose fields are all written, to be sealed and then masked, in place.
pub const Finished = struct {
    type: Type,
    /// The whole packet, tag included.
    bytes: []u8,
    number_at: usize,
    payload_at: usize,

    /// The associated data of the seal.
    pub fn header(finished: *const Finished) []const u8 {
        return finished.bytes[0..finished.payload_at];
    }

    /// The frames, sealed where they lie.
    pub fn payload(finished: *const Finished) []u8 {
        return finished.bytes[finished.payload_at .. finished.bytes.len - tag_len];
    }

    /// Where the seal puts its tag.
    pub fn tag(finished: *const Finished) *[tag_len]u8 {
        return finished.bytes[finished.bytes.len - tag_len ..][0..tag_len];
    }

    /// What the mask is made from, once the payload is sealed.
    pub fn sample(finished: *const Finished) *const [sample_len]u8 {
        return sampleAt(finished.bytes, finished.number_at);
    }

    /// Protects the header, once, after the seal. The packet can be sent.
    pub fn mask(finished: *const Finished, with: *const [mask_len]u8) void {
        finished.bytes[0] ^= with[0] & finished.type.protectedBits();
        xorNumber(finished.bytes[finished.number_at..finished.payload_at], with);
    }
};

fn sampleAt(bytes: []const u8, number_at: usize) *const [sample_len]u8 {
    return bytes[number_at + max_number_len ..][0..sample_len];
}

fn xorNumber(number: []u8, mask: *const [mask_len]u8) void {
    for (number, mask[1..][0..number.len]) |*byte, bits| byte.* ^= bits;
}
