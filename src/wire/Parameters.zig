//! Transport parameters (RFC 9000 §18, `max_datagram_frame_size` of RFC 9221 §3 and `version_information` of
//! RFC 9368 §3): what each end tells the other
//! about itself, once, inside the TLS handshake. A field left as it is here is not sent, as it is what the peer takes
//! an absent one for. Parameters this package does not know are passed over.
const std = @import("std");
const aegis = @import("aegis");
const varint = @import("varint.zig");
const Cursor = @import("Cursor.zig");
const Code = @import("code.zig").Code;
const ConnectionId = @import("ConnectionId.zig");
const ResetToken = @import("ResetToken.zig");
const stream = @import("stream.zig");
const version = @import("version.zig");
const ack = @import("ack.zig");
const Io = std.Io;

const Parameters = @This();

pub const Milliseconds = aegis.units.Duration(.millisecond, u64);
/// The largest datagram an endpoint takes: 1200 bytes at least.
pub const UdpPayloadSize = aegis.int.Ranged(u64, 1200, std.math.maxInt(u62));
/// How long an endpoint may hold an acknowledgment back, in milliseconds: under 2^14.
pub const MaxAckDelay = aegis.int.Ranged(u16, 0, (1 << 14) - 1);
/// How many of its peer's connection ids an endpoint keeps: two at least.
pub const ConnectionIdLimit = aegis.int.Ranged(u64, 2, std.math.maxInt(u62));

/// Where the client sent its first Initial packet. A server always sends it, a client never.
original_destination_connection_id: ?ConnectionId = null,
/// The source id of the sender's first Initial packet. Both ends always send it.
initial_source_connection_id: ?ConnectionId = null,
/// The source id of the server's Retry, sent by a server where there was one.
retry_source_connection_id: ?ConnectionId = null,
/// The token of the id the handshake ran under. Only a server sends one.
stateless_reset_token: ?ResetToken = null,
/// Another address of the server's to move to after the handshake. Only a server sends one.
preferred_address: ?PreferredAddress = null,
/// 0 for no limit. One of more than 2^62-1 is sent as that.
max_idle_timeout: Milliseconds = .fromRaw(0),
max_udp_payload_size: UdpPayloadSize = .literal(65527),
initial_max_data: u62 = 0,
/// For the bidirectional streams the sender of the parameters opens.
initial_max_stream_data_bidi_local: u62 = 0,
/// For the bidirectional streams the receiver of the parameters opens.
initial_max_stream_data_bidi_remote: u62 = 0,
initial_max_stream_data_uni: u62 = 0,
initial_max_streams_bidi: stream.StreamCount = .literal(0),
initial_max_streams_uni: stream.StreamCount = .literal(0),
ack_delay_exponent: ack.DelayExponent = .literal(3),
max_ack_delay: MaxAckDelay = .literal(25),
disable_active_migration: bool = false,
active_connection_id_limit: ConnectionIdLimit = .literal(2),
/// The largest DATAGRAM frame the sender takes, its type and length counted; 0 where it takes none.
max_datagram_frame_size: u62 = 0,
/// The version the sender chose, and those it speaks. Null from one that does not say.
version_information: ?VersionInformation = null,
/// Whether the sender takes RESET_STREAM_AT frames (draft-ietf-quic-reliable-stream-reset-11 §3).
reset_stream_at: bool = false,

/// What an end says of its versions (RFC 9368 §3).
pub const VersionInformation = struct {
    /// The version the sender uses. It may be one that is not spoken here.
    chosen: version.Version,
    /// Of the versions the sender lists those spoken here, in its order.
    available: version.Order = .{},
    /// One it lists that is not spoken here: the chosen one where it is among them, and else the first.
    other: ?version.Version = null,

    /// The parameter's number.
    pub const id: u62 = @backingInt(Id.version_information);
    /// The most bytes `write` takes.
    const max_len = (1 + version.Order.max + 1) * @sizeOf(u32);

    fn read(cursor: *Cursor) Error!VersionInformation {
        if (cursor.rest.len < @sizeOf(u32) or cursor.rest.len % @sizeOf(u32) != 0) return error.WrongLength;
        var information: VersionInformation = .{ .chosen = try readVersion(cursor) };
        while (!cursor.isEmpty()) {
            const listed = try readVersion(cursor);
            // One that stands there twice counts where it stood first.
            if (listed.spoken()) |spoken| {
                _ = information.available.add(spoken);
            } else if (information.other == null or listed == information.chosen) information.other = listed;
        }
        return information;
    }

    fn readVersion(cursor: *Cursor) Error!version.Version {
        const listed: version.Version = @fromBackingInt(try cursor.int(u32));
        // 0 is no version, and refused wherever it stands (§4).
        return if (listed == .negotiation) error.OutOfRange else listed;
    }

    fn write(information: *const VersionInformation, w: *Io.Writer) Io.Writer.Error!void {
        try w.writeInt(u32, @backingInt(information.chosen), .big);
        for (information.available.slice()) |spoken| try w.writeInt(u32, @backingInt(spoken.number()), .big);
        if (information.other) |other| try w.writeInt(u32, @backingInt(other), .big);
    }

    /// Whether the chosen version is one of those listed.
    fn isChosenListed(information: *const VersionInformation) bool {
        if (information.chosen.spoken()) |spoken| return information.available.contains(spoken);
        return information.other == information.chosen;
    }
};

/// A server's other address, with a connection id to use there.
pub const PreferredAddress = struct {
    /// Null where the server gives none of this family.
    ip4: ?Io.net.Ip4Address = null,
    ip6: ?Io.net.Ip6Address = null,
    /// Its sequence number is 1. Not empty.
    connection_id: ConnectionId,
    reset_token: ResetToken,

    fn read(cursor: *Cursor) Error!PreferredAddress {
        const ip4: Io.net.Ip4Address = .{ .bytes = (try cursor.array(4)).*, .port = try cursor.int(u16) };
        const ip6: Io.net.Ip6Address = .{ .bytes = (try cursor.array(16)).*, .port = try cursor.int(u16) };
        const connection_id: ConnectionId = try .init(try cursor.take(try cursor.int(u8)));
        const token = try cursor.array(ResetToken.len);
        return .{
            .ip4 = if (ip4.port == 0 and std.mem.allEqual(u8, &ip4.bytes, 0)) null else ip4,
            .ip6 = if (ip6.port == 0 and std.mem.allEqual(u8, &ip6.bytes, 0)) null else ip6,
            .connection_id = connection_id,
            .reset_token = .{ .bytes = token.* },
        };
    }

    fn write(address: *const PreferredAddress, w: *Io.Writer) Io.Writer.Error!void {
        const ip4: Io.net.Ip4Address = address.ip4 orelse .{ .bytes = @splat(0), .port = 0 };
        const ip6: Io.net.Ip6Address = address.ip6 orelse .{ .bytes = @splat(0), .port = 0 };
        try w.writeAll(&ip4.bytes);
        try w.writeInt(u16, ip4.port, .big);
        try w.writeAll(&ip6.bytes);
        try w.writeInt(u16, ip6.port, .big);
        try w.writeByte(@intCast(address.connection_id.len())); // safe: at most 20
        try w.writeAll(address.connection_id.slice());
        try w.writeAll(&address.reset_token.bytes);
    }
};

/// What a client keeps of a server's parameters for the early data of a later connection (§7.4.1), and a server of its own
/// in the ticket. The ids, the token, the other address, the versions and what is said of ACKs hold for one connection alone.
pub fn remembered(parameters: *const Parameters) Parameters {
    var kept = parameters.*;
    // `write` and `read` ask for these two.
    kept.original_destination_connection_id = .empty;
    kept.initial_source_connection_id = .empty;
    const absent: Parameters = .{};
    kept.retry_source_connection_id = null;
    kept.stateless_reset_token = null;
    kept.preferred_address = null;
    kept.version_information = null;
    kept.ack_delay_exponent = absent.ack_delay_exponent;
    kept.max_ack_delay = absent.max_ack_delay;
    return kept;
}

/// The most bytes `write` takes for what `remembered` gives.
pub const max_remembered_len = 2 * 2 + 10 * (1 + 1 + varint.max_len) + 2 * 2;

/// Whether all a client may have used of what it `remembered` holds: no limit is lower (§7.4.1, and RFC 9221 §3), and
/// RESET_STREAM_AT frames are still taken.
pub fn holds(parameters: *const Parameters, before: *const Parameters) bool {
    if (parameters.active_connection_id_limit.compare(before.active_connection_id_limit) == .lt) return false;
    if (parameters.initial_max_data < before.initial_max_data) return false;
    if (parameters.initial_max_stream_data_bidi_local < before.initial_max_stream_data_bidi_local) return false;
    if (parameters.initial_max_stream_data_bidi_remote < before.initial_max_stream_data_bidi_remote) return false;
    if (parameters.initial_max_stream_data_uni < before.initial_max_stream_data_uni) return false;
    if (parameters.initial_max_streams_bidi.compare(before.initial_max_streams_bidi) == .lt) return false;
    if (parameters.initial_max_streams_uni.compare(before.initial_max_streams_uni) == .lt) return false;
    if (before.reset_stream_at and !parameters.reset_stream_at) return false;
    return parameters.max_datagram_frame_size >= before.max_datagram_frame_size;
}

/// The rules a set of parameters breaks as a whole, whether received or to be sent.
pub const Invalid = error{
    /// A client gave a parameter that is a server's to give.
    ServerOnlyParameter,
    /// An id is missing that its sender always gives (§7.3).
    MissingConnectionId,
    /// A preferred address with an id of no bytes, or from a server whose own id has none.
    PreferredAddressWithoutId,
    /// A client whose chosen version is not among those it lists (RFC 9368 §4).
    ChosenVersionNotListed,
};

/// Why parameters are refused. Each closes the connection, with the code `codeOf` gives.
pub const Error = Invalid || Cursor.Error || ConnectionId.Error || error{
    /// A parameter given twice.
    DuplicateParameter,
    /// A value shorter or longer than its length says.
    WrongLength,
    /// A number outside what the RFC allows.
    OutOfRange,
};

/// The code a connection closes with: one for all of them (§7.4).
pub fn codeOf(err: Error) Code {
    return switch (err) {
        error.ServerOnlyParameter, error.MissingConnectionId, error.PreferredAddressWithoutId, error.ChosenVersionNotListed => .transport_parameter_error,
        error.Truncated, error.ConnectionIdTooLong, error.DuplicateParameter => .transport_parameter_error,
        error.WrongLength, error.OutOfRange => .transport_parameter_error,
    };
}

/// The parameters' numbers on the wire.
const Id = enum(u62) {
    original_destination_connection_id = 0x00,
    max_idle_timeout = 0x01,
    stateless_reset_token = 0x02,
    max_udp_payload_size = 0x03,
    initial_max_data = 0x04,
    initial_max_stream_data_bidi_local = 0x05,
    initial_max_stream_data_bidi_remote = 0x06,
    initial_max_stream_data_uni = 0x07,
    initial_max_streams_bidi = 0x08,
    initial_max_streams_uni = 0x09,
    ack_delay_exponent = 0x0a,
    max_ack_delay = 0x0b,
    disable_active_migration = 0x0c,
    preferred_address = 0x0d,
    active_connection_id_limit = 0x0e,
    initial_source_connection_id = 0x0f,
    retry_source_connection_id = 0x10,
    version_information = 0x11,
    reset_stream_at = 0x1d,
    max_datagram_frame_size = 0x20,
    _,
};

/// Reads the parameters `sender` gave, the whole of the TLS extension's data. Whether the ids in them are those of the
/// packets is for the connection to compare.
///
/// One this package does not know may stand twice unseen: to look for that takes a table as long as a peer likes.
pub fn read(bytes: []const u8, sender: stream.Role) Error!Parameters {
    var parameters: Parameters = .{};
    var seen: u64 = 0;
    var cursor: Cursor = .init(bytes);
    while (!cursor.isEmpty()) {
        const id: Id = @fromBackingInt(try cursor.number());
        var value: Cursor = .init(try cursor.prefixed());
        switch (id) {
            _ => continue,
            else => {},
        }
        const bit = @as(u64, 1) << @intCast(@backingInt(id)); // safe: every id that has a name is below 64
        if ((seen & bit) != 0) return error.DuplicateParameter;
        seen |= bit;
        try parameters.readValue(id, &value);
        if (!value.isEmpty()) return error.WrongLength;
    }
    try parameters.check(sender);
    return parameters;
}

/// Writes the parameters as `sender` gives them. They are checked before a byte is written.
pub fn write(parameters: *const Parameters, w: *Io.Writer, sender: stream.Role) (Io.Writer.Error || Invalid)!void {
    try parameters.check(sender);
    for (std.enums.values(Id)) |id| {
        var buffer: [max_value_len]u8 = undefined;
        var value: Io.Writer = .fixed(&buffer);
        if (!try parameters.writeValue(id, &value)) continue;
        try varint.write(w, @backingInt(id));
        try varint.write(w, @intCast(value.end)); // safe: at most `max_value_len`
        try w.writeAll(value.buffered());
    }
}

/// The longest value there is, a preferred address.
const max_value_len = 4 + 2 + 16 + 2 + 1 + ConnectionId.max_len + ResetToken.len;

/// The most bytes `write` takes: for each parameter its id, the length of its value and the value.
pub const max_encoded_len = std.enums.values(Id).len * (1 + 1) + max_value_len + 3 * ConnectionId.max_len + ResetToken.len + VersionInformation.max_len + 12 * varint.max_len;

fn check(parameters: *const Parameters, sender: stream.Role) Invalid!void {
    const own = if (parameters.initial_source_connection_id) |*id| id else return error.MissingConnectionId;
    switch (sender) {
        .client => {
            if (parameters.original_destination_connection_id != null) return error.ServerOnlyParameter;
            if (parameters.retry_source_connection_id != null) return error.ServerOnlyParameter;
            if (parameters.stateless_reset_token != null) return error.ServerOnlyParameter;
            if (parameters.preferred_address != null) return error.ServerOnlyParameter;
            const information = if (parameters.version_information) |*information| information else return;
            if (!information.isChosenListed()) return error.ChosenVersionNotListed;
        },
        .server => {
            if (parameters.original_destination_connection_id == null) return error.MissingConnectionId;
            const preferred = if (parameters.preferred_address) |*address| address else return;
            if (own.len() == 0 or preferred.connection_id.len() == 0) return error.PreferredAddressWithoutId;
        },
    }
}

/// Reads one parameter's value. The caller sees to it that nothing of the value is left.
fn readValue(parameters: *Parameters, id: Id, value: *Cursor) Error!void {
    switch (id) {
        .original_destination_connection_id => parameters.original_destination_connection_id = try readId(value),
        .max_idle_timeout => parameters.max_idle_timeout = .fromRaw(try readNumber(value)),
        .stateless_reset_token => parameters.stateless_reset_token = .{ .bytes = (try value.array(ResetToken.len)).* },
        .max_udp_payload_size => parameters.max_udp_payload_size = try .init(try readNumber(value)),
        .initial_max_data => parameters.initial_max_data = try readNumber(value),
        .initial_max_stream_data_bidi_local => parameters.initial_max_stream_data_bidi_local = try readNumber(value),
        .initial_max_stream_data_bidi_remote => parameters.initial_max_stream_data_bidi_remote = try readNumber(value),
        .initial_max_stream_data_uni => parameters.initial_max_stream_data_uni = try readNumber(value),
        .initial_max_streams_bidi => parameters.initial_max_streams_bidi = try .init(try readNumber(value)),
        .initial_max_streams_uni => parameters.initial_max_streams_uni = try .init(try readNumber(value)),
        .ack_delay_exponent => parameters.ack_delay_exponent = try .init(try readSmall(u8, value)),
        .max_ack_delay => parameters.max_ack_delay = try .init(try readSmall(u16, value)),
        .disable_active_migration => parameters.disable_active_migration = true,
        .preferred_address => parameters.preferred_address = try .read(value),
        .active_connection_id_limit => parameters.active_connection_id_limit = try .init(try readNumber(value)),
        .initial_source_connection_id => parameters.initial_source_connection_id = try readId(value),
        .retry_source_connection_id => parameters.retry_source_connection_id = try readId(value),
        .version_information => parameters.version_information = try .read(value),
        .reset_stream_at => parameters.reset_stream_at = true,
        .max_datagram_frame_size => parameters.max_datagram_frame_size = try readNumber(value),
        _ => {},
    }
}

/// Writes one parameter's value. False where it is not sent, being what an absent one means.
fn writeValue(parameters: *const Parameters, id: Id, w: *Io.Writer) Io.Writer.Error!bool {
    const absent: Parameters = .{};
    switch (id) {
        .original_destination_connection_id => return writeId(w, parameters.original_destination_connection_id),
        .max_idle_timeout => return writeNumber(w, @min(parameters.max_idle_timeout.raw(), std.math.maxInt(u62)), 0),
        .stateless_reset_token => {
            const token = parameters.stateless_reset_token orelse return false;
            try w.writeAll(&token.bytes);
            return true;
        },
        .max_udp_payload_size => return writeNumber(w, parameters.max_udp_payload_size.widen(u62), absent.max_udp_payload_size.widen(u62)),
        .initial_max_data => return writeNumber(w, parameters.initial_max_data, 0),
        .initial_max_stream_data_bidi_local => return writeNumber(w, parameters.initial_max_stream_data_bidi_local, 0),
        .initial_max_stream_data_bidi_remote => return writeNumber(w, parameters.initial_max_stream_data_bidi_remote, 0),
        .initial_max_stream_data_uni => return writeNumber(w, parameters.initial_max_stream_data_uni, 0),
        .initial_max_streams_bidi => return writeNumber(w, parameters.initial_max_streams_bidi.widen(u62), 0),
        .initial_max_streams_uni => return writeNumber(w, parameters.initial_max_streams_uni.widen(u62), 0),
        .ack_delay_exponent => return writeNumber(w, parameters.ack_delay_exponent.widen(u62), absent.ack_delay_exponent.widen(u62)),
        .max_ack_delay => return writeNumber(w, parameters.max_ack_delay.widen(u62), absent.max_ack_delay.widen(u62)),
        .disable_active_migration => return parameters.disable_active_migration,
        .preferred_address => {
            const address = if (parameters.preferred_address) |*address| address else return false;
            try address.write(w);
            return true;
        },
        .active_connection_id_limit => return writeNumber(w, parameters.active_connection_id_limit.widen(u62), absent.active_connection_id_limit.widen(u62)),
        .initial_source_connection_id => return writeId(w, parameters.initial_source_connection_id),
        .retry_source_connection_id => return writeId(w, parameters.retry_source_connection_id),
        .version_information => {
            const information = if (parameters.version_information) |*information| information else return false;
            try information.write(w);
            return true;
        },
        .reset_stream_at => return parameters.reset_stream_at,
        .max_datagram_frame_size => return writeNumber(w, parameters.max_datagram_frame_size, 0),
        _ => return false,
    }
}

/// A number, all of its value; a byte too many is `WrongLength`, and so is one too few.
fn readNumber(value: *Cursor) error{WrongLength}!u62 {
    return value.number() catch |err| switch (err) {
        error.Truncated => return error.WrongLength,
    };
}

/// A number whose bounds lie inside `T`.
fn readSmall(comptime T: type, value: *Cursor) error{ WrongLength, OutOfRange }!T {
    return aegis.int.narrow(T, try readNumber(value)) orelse return error.OutOfRange;
}

/// An id, which is the whole of its value.
fn readId(value: *Cursor) (Cursor.Error || ConnectionId.Error)!ConnectionId {
    return .init(try value.take(value.rest.len));
}

/// Writes `number` unless it is `absent`.
fn writeNumber(w: *Io.Writer, number: u62, absent: u62) Io.Writer.Error!bool {
    if (number == absent) return false;
    try varint.write(w, number);
    return true;
}

fn writeId(w: *Io.Writer, id: ?ConnectionId) Io.Writer.Error!bool {
    const given = id orelse return false;
    try w.writeAll(given.slice());
    return true;
}
