//! Frames (RFC 9000 §19, RFC 9221's DATAGRAM frames, and the RESET_STREAM_AT frame of
//! draft-ietf-quic-reliable-stream-reset-11): what a packet's opened payload is a row of. `Frames` reads them one by one
//! and refuses what the packet's type, the receiver or the RFC's bounds do not allow; `Frame.write` writes one, under the
//! same bounds. Data is lent from the payload, never copied.
const std = @import("std");
const varint = @import("varint.zig");
const Cursor = @import("Cursor.zig");
const Code = @import("code.zig").Code;
const ConnectionId = @import("ConnectionId.zig");
const ResetToken = @import("ResetToken.zig");
const stream = @import("stream.zig");
const packet = @import("packet.zig");
const ack = @import("ack.zig");
const Io = std.Io;

/// A frame's type. Some carry flags in their low bits, and each combination has its name here.
pub const Type = enum(u62) {
    padding = 0x00,
    ping = 0x01,
    ack = 0x02,
    ack_ecn = 0x03,
    reset_stream = 0x04,
    stop_sending = 0x05,
    crypto = 0x06,
    new_token = 0x07,
    stream = 0x08,
    stream_fin = 0x09,
    stream_len = 0x0a,
    stream_len_fin = 0x0b,
    stream_off = 0x0c,
    stream_off_fin = 0x0d,
    stream_off_len = 0x0e,
    stream_off_len_fin = 0x0f,
    max_data = 0x10,
    max_stream_data = 0x11,
    max_streams_bidi = 0x12,
    max_streams_uni = 0x13,
    data_blocked = 0x14,
    stream_data_blocked = 0x15,
    streams_blocked_bidi = 0x16,
    streams_blocked_uni = 0x17,
    new_connection_id = 0x18,
    retire_connection_id = 0x19,
    path_challenge = 0x1a,
    path_response = 0x1b,
    connection_close = 0x1c,
    /// A CONNECTION_CLOSE with an application's code.
    application_close = 0x1d,
    handshake_done = 0x1e,
    reset_stream_at = 0x24,
    datagram = 0x30,
    datagram_len = 0x31,
    _,

    /// Whether a packet of this type may carry the frame (§12.4, table 3 with erratum 7365, and §12.5). No packet may carry
    /// one of a type not named here.
    pub fn isAllowedIn(kind: Type, in: packet.Type) bool {
        return switch (kind) {
            .padding, .ping, .connection_close => true,
            .ack, .ack_ecn, .crypto => in != .zero_rtt,
            .new_token, .retire_connection_id, .path_response, .handshake_done => in == .one_rtt,
            .reset_stream, .reset_stream_at, .stop_sending => in.space() == .application,
            .stream, .stream_fin, .stream_len, .stream_len_fin => in.space() == .application,
            .stream_off, .stream_off_fin, .stream_off_len, .stream_off_len_fin => in.space() == .application,
            .max_data, .max_stream_data, .max_streams_bidi, .max_streams_uni => in.space() == .application,
            .data_blocked, .stream_data_blocked, .streams_blocked_bidi, .streams_blocked_uni => in.space() == .application,
            .new_connection_id, .path_challenge, .application_close => in.space() == .application,
            .datagram, .datagram_len => in.space() == .application,
            _ => false,
        };
    }

    /// Whether a server alone may send the frame.
    pub fn isServerOnly(kind: Type) bool {
        return kind == .new_token or kind == .handshake_done;
    }

    /// Whether a packet with the frame asks to be acknowledged (§13.2).
    pub fn isAckEliciting(kind: Type) bool {
        return switch (kind) {
            .padding, .ack, .ack_ecn, .connection_close, .application_close => false,
            else => true,
        };
    }

    /// Whether a packet with the frame counts as in flight for congestion control (§12.4 with erratum 8240).
    pub fn isInFlight(kind: Type) bool {
        return kind == .padding or kind.isAckEliciting();
    }

    /// Whether a packet of nothing but such frames probes a path, and is no sign that its sender moved there (§9.1).
    pub fn isProbing(kind: Type) bool {
        return switch (kind) {
            .padding, .new_connection_id, .path_challenge, .path_response => true,
            else => false,
        };
    }
};

/// Whether a frame with data says how much it has. One that does not has the rest of the packet, so it is the last.
pub const Extent = enum { counted, rest };

pub const ResetStream = struct { stream: stream.StreamId, code: u62, final_size: u62 };
/// A reset whose stream is still delivered up to `reliable_size`, which is no more than `final_size`. With 0 it says what
/// a RESET_STREAM frame does.
pub const ResetStreamAt = struct { stream: stream.StreamId, code: u62, final_size: u62, reliable_size: u62 };
pub const StopSending = struct { stream: stream.StreamId, code: u62 };
pub const StreamData = struct { stream: stream.StreamId, maximum: u62 };
pub const StreamLimit = struct { direction: stream.Direction, maximum: stream.StreamCount };

/// Bytes of the handshake, in the row of its own that each level of encryption has.
pub const Crypto = struct {
    offset: u62,
    data: []const u8,

    /// The most bytes of data a frame at `offset` carries in `room` bytes, null where not even its fields fit.
    pub fn mostData(offset: u62, room: usize) ?usize {
        const fields = 1 + varint.encodedLen(offset);
        return if (room < fields) null else countedData(room - fields);
    }
};

/// Bytes of a stream.
pub const Stream = struct {
    stream: stream.StreamId,
    offset: u62 = 0,
    data: []const u8,
    /// Whether the stream ends with this data.
    fin: bool = false,
    extent: Extent = .counted,

    /// The most bytes of data a frame at `offset` carries in `room` bytes, null where not even its fields fit.
    pub fn mostData(id: stream.StreamId, offset: u62, extent: Extent, room: usize) ?usize {
        const fields = fieldsLen(id, offset);
        if (room < fields) return null;
        return switch (extent) {
            .counted => countedData(room - fields),
            .rest => room - fields,
        };
    }

    fn fieldsLen(id: stream.StreamId, offset: u62) usize {
        return 1 + varint.encodedLen(id.int()) + if (offset == 0) 0 else varint.encodedLen(offset);
    }

    fn kind(frame: Stream) Type {
        const off: u62 = if (frame.offset == 0) 0 else stream_off_bit;
        const len: u62 = if (frame.extent == .counted) stream_len_bit else 0;
        const fin: u62 = if (frame.fin) stream_fin_bit else 0;
        return @fromBackingInt(@backingInt(Type.stream) | off | len | fin);
    }
};

const stream_off_bit: u62 = 0x04;
const stream_len_bit: u62 = 0x02;
const stream_fin_bit: u62 = 0x01;

/// An id the peer may be sent to by.
pub const NewConnectionId = struct {
    sequence: u62,
    /// The ids before this one are to be given up.
    retire_prior_to: u62,
    /// Not empty.
    connection_id: ConnectionId,
    reset_token: ResetToken,
};

/// The connection is over.
pub const ConnectionClose = struct {
    cause: Cause,
    /// For a person who looks for the fault. UTF-8 is asked for and not promised.
    reason: []const u8 = "",

    pub const Cause = union(enum) {
        transport: Transport,
        /// The application's own code.
        application: u62,
    };

    /// `frame` is the type of the frame that was at fault, `.padding` where none is known.
    pub const Transport = struct { code: Code, frame: Type = .padding };
};

/// A message of the application's that is sent once.
pub const Datagram = struct { data: []const u8, extent: Extent = .counted };

/// One frame.
pub const Frame = union(enum) {
    /// PADDING frames in a row, and how many.
    padding: usize,
    ping,
    /// As it was received. `ack.Report` writes one from a list of ranges.
    ack: ack.Ack,
    reset_stream: ResetStream,
    reset_stream_at: ResetStreamAt,
    stop_sending: StopSending,
    crypto: Crypto,
    /// A token for a later connection's first packet. Not empty.
    new_token: []const u8,
    stream: Stream,
    max_data: u62,
    max_stream_data: StreamData,
    max_streams: StreamLimit,
    data_blocked: u62,
    stream_data_blocked: StreamData,
    streams_blocked: StreamLimit,
    new_connection_id: NewConnectionId,
    /// The sequence number of the id that is given up.
    retire_connection_id: u62,
    path_challenge: [8]u8,
    path_response: [8]u8,
    connection_close: ConnectionClose,
    handshake_done,
    datagram: Datagram,

    /// The type the frame is written with.
    pub fn kind(frame: *const Frame) Type {
        return switch (frame.*) {
            .padding => .padding,
            .ping => .ping,
            .ack => |received| if (received.ecn == null) .ack else .ack_ecn,
            .reset_stream => .reset_stream,
            .reset_stream_at => .reset_stream_at,
            .stop_sending => .stop_sending,
            .crypto => .crypto,
            .new_token => .new_token,
            .stream => |data| data.kind(),
            .max_data => .max_data,
            .max_stream_data => .max_stream_data,
            .max_streams => |limit| if (limit.direction == .bidirectional) .max_streams_bidi else .max_streams_uni,
            .data_blocked => .data_blocked,
            .stream_data_blocked => .stream_data_blocked,
            .streams_blocked => |limit| if (limit.direction == .bidirectional) .streams_blocked_bidi else .streams_blocked_uni,
            .new_connection_id => .new_connection_id,
            .retire_connection_id => .retire_connection_id,
            .path_challenge => .path_challenge,
            .path_response => .path_response,
            .connection_close => |close| if (close.cause == .transport) .connection_close else .application_close,
            .handshake_done => .handshake_done,
            .datagram => |message| if (message.extent == .counted) .datagram_len else .datagram,
        };
    }

    /// Refuses the frame whose fields no peer would take: the same bounds for one received and one to write.
    fn check(frame: *const Frame) Unencodable!void {
        switch (frame.*) {
            .crypto => |data| try endsInRange(data.offset, data.data),
            .stream => |data| try endsInRange(data.offset, data.data),
            .reset_stream_at => |reset| if (reset.reliable_size > reset.final_size) return error.ReliableSizeTooLarge,
            .new_token => |token| if (token.len == 0) return error.EmptyToken,
            .new_connection_id => |new| {
                if (new.connection_id.len() == 0) return error.ConnectionIdLength;
                if (new.retire_prior_to > new.sequence) return error.RetiredBeforeIssued;
            },
            else => {},
        }
    }

    /// Writes the frame in the fewest bytes. It is checked before a byte is written; one that does not fit leaves a part
    /// behind, so ask `encodedLen` first where that matters.
    pub fn write(frame: *const Frame, w: *Io.Writer) (Io.Writer.Error || Unencodable)!void {
        try frame.check();
        switch (frame.*) {
            .padding => |many| return w.splatByteAll(0, many),
            else => try varint.write(w, @backingInt(frame.kind())),
        }
        switch (frame.*) {
            .padding, .ping, .handshake_done => {},
            .ack => |*received| try received.write(w),
            .crypto => |data| {
                try varint.write(w, data.offset);
                try writePrefixed(w, data.data);
            },
            .new_token => |token| try writePrefixed(w, token),
            .stream => |data| {
                try varint.write(w, data.stream.int());
                if (data.offset != 0) try varint.write(w, data.offset);
                try writeExtent(w, data.extent, data.data);
            },
            .new_connection_id => |*new| {
                try varint.write(w, new.sequence);
                try varint.write(w, new.retire_prior_to);
                try w.writeByte(@intCast(new.connection_id.len())); // safe: at most 20
                try w.writeAll(new.connection_id.slice());
                try w.writeAll(&new.reset_token.bytes);
            },
            .path_challenge, .path_response => |*data| try w.writeAll(data),
            .connection_close => |close| {
                switch (close.cause) {
                    .transport => |transport| {
                        try varint.write(w, @backingInt(transport.code));
                        try varint.write(w, @backingInt(transport.frame));
                    },
                    .application => |code| try varint.write(w, code),
                }
                try writePrefixed(w, close.reason);
            },
            .datagram => |message| try writeExtent(w, message.extent, message.data),
            .reset_stream, .stop_sending, .max_data, .max_stream_data, .max_streams, .data_blocked => try frame.writeNumbers(w),
            .reset_stream_at, .stream_data_blocked, .streams_blocked, .retire_connection_id => try frame.writeNumbers(w),
        }
    }

    /// Writes the fields of a frame that has nothing but numbers.
    fn writeNumbers(frame: *const Frame, w: *Io.Writer) Io.Writer.Error!void {
        const fields = frame.numbers();
        for (fields.values[0..fields.len]) |value| try varint.write(w, value);
    }

    /// The bytes `write` takes, the frame's type among them.
    pub fn encodedLen(frame: *const Frame) usize {
        return switch (frame.*) {
            .padding => |many| many,
            .ping, .handshake_done => 1,
            .ack => |*received| 1 + received.encodedLen(),
            .crypto => |data| 1 + varint.encodedLen(data.offset) + prefixedLen(data.data),
            .new_token => |token| 1 + prefixedLen(token),
            .stream => |data| Stream.fieldsLen(data.stream, data.offset) + extentLen(data.extent, data.data),
            .new_connection_id => |*new| 1 + varint.encodedLen(new.sequence) + varint.encodedLen(new.retire_prior_to) +
                1 + new.connection_id.len() + ResetToken.len,
            .path_challenge, .path_response => |data| 1 + data.len,
            .connection_close => |close| 1 + prefixedLen(close.reason) + switch (close.cause) {
                .transport => |transport| varint.encodedLen(@backingInt(transport.code)) + varint.encodedLen(@backingInt(transport.frame)),
                .application => |code| varint.encodedLen(code),
            },
            .datagram => |message| 1 + extentLen(message.extent, message.data),
            .reset_stream, .stop_sending, .max_data, .max_stream_data, .max_streams, .data_blocked => frame.numbersLen(),
            .reset_stream_at, .stream_data_blocked, .streams_blocked, .retire_connection_id => frame.numbersLen(),
        };
    }

    fn numbersLen(frame: *const Frame) usize {
        const fields = frame.numbers();
        var len: usize = 1;
        for (fields.values[0..fields.len]) |value| len += varint.encodedLen(value);
        return len;
    }

    /// The fields of a frame that has nothing but numbers, in their order.
    fn numbers(frame: *const Frame) Numbers {
        return switch (frame.*) {
            .reset_stream => |reset| .{ .values = .{ reset.stream.int(), reset.code, reset.final_size, 0 }, .len = 3 },
            .reset_stream_at => |reset| .{ .values = .{ reset.stream.int(), reset.code, reset.final_size, reset.reliable_size }, .len = 4 },
            .stop_sending => |stop| .{ .values = .{ stop.stream.int(), stop.code, 0, 0 }, .len = 2 },
            .max_stream_data, .stream_data_blocked => |limit| .{ .values = .{ limit.stream.int(), limit.maximum, 0, 0 }, .len = 2 },
            .max_data, .data_blocked, .retire_connection_id => |value| .{ .values = .{ value, 0, 0, 0 }, .len = 1 },
            .max_streams, .streams_blocked => |limit| .{ .values = .{ limit.maximum.widen(u62), 0, 0, 0 }, .len = 1 },
            else => .{ .values = @splat(0), .len = 0 },
        };
    }

    const Numbers = struct { values: [4]u62, len: usize };
};

/// The bounds a frame's own fields break, whoever sends it.
pub const Unencodable = error{
    /// A stream's or the handshake's data reaches past 2^62-1.
    OffsetTooLarge,
    /// A RESET_STREAM_AT frame that promises more of the stream than there is.
    ReliableSizeTooLarge,
    /// A NEW_TOKEN frame without a token.
    EmptyToken,
    /// A NEW_CONNECTION_ID frame whose id has no bytes, or more than 20.
    ConnectionIdLength,
    /// A NEW_CONNECTION_ID frame that gives up the id it brings.
    RetiredBeforeIssued,
};

/// Why a packet's payload is refused. Each closes the connection, with the code `codeOf` gives.
pub const Error = Unencodable || ack.Error || error{
    /// A packet without a frame.
    NoFrames,
    /// A type this package does not know, or one this end did not say it takes: nobody sends either unasked.
    UnknownFrame,
    /// A type in more bytes than it needs.
    LongFrameType,
    /// A frame that a packet of this type may not carry.
    FrameNotAllowed,
    /// A frame only a server sends, received by one.
    ServerOnlyFrame,
    /// More than 2^60 streams.
    TooManyStreams,
    /// A DATAGRAM frame larger than this endpoint said it takes, or any where it takes none.
    DatagramTooLarge,
};

/// The code a connection closes with. Where the RFC leaves a choice it is the one that says the most about the frame.
pub fn codeOf(err: Error) Code {
    return switch (err) {
        // §12.4, and §19.7 and §19.20 for what a server gets.
        error.NoFrames, error.LongFrameType, error.FrameNotAllowed, error.ServerOnlyFrame => .protocol_violation,
        // RFC 9221 §3.
        error.DatagramTooLarge => .protocol_violation,
        // §12.4 and §20.1.
        error.UnknownFrame, error.Truncated => .frame_encoding_error,
        // §19.3.1, §19.6 and §19.8, §19.7, §19.11 and §19.14, §19.15.
        error.NegativePacketNumber, error.OffsetTooLarge, error.EmptyToken => .frame_encoding_error,
        error.TooManyStreams, error.ConnectionIdLength, error.RetiredBeforeIssued => .frame_encoding_error,
        // draft-ietf-quic-reliable-stream-reset-11 §4.
        error.ReliableSizeTooLarge => .frame_encoding_error,
    };
}

/// What decides whether a frame may be there, besides its own bytes.
pub const Rules = struct {
    /// The packet it came in.
    in: packet.Type,
    /// The end that reads it.
    receiver: stream.Role,
    /// The `max_datagram_frame_size` this endpoint sent: 0 where it takes no DATAGRAM frames.
    max_datagram_frame_size: u62 = 0,
    /// Whether this endpoint sent the `reset_stream_at` parameter. Without it the frame is one it does not know.
    takes_reset_stream_at: bool = false,
};

/// The frames of one packet's payload, first to last.
pub const Frames = struct {
    cursor: Cursor,
    rules: Rules,
    /// The type of the frame read last, or of the one refused: what a CONNECTION_CLOSE names.
    type: Type = .padding,
    /// The bytes the frame read last took.
    len: usize = 0,

    /// `payload` is opened, without its tag.
    pub fn init(payload: []const u8, rules: Rules) Frames {
        return .{ .cursor = .init(payload), .rules = rules };
    }

    /// The next frame, null after the last. Refused, the walk stays where it is and gives the same error again. What
    /// the frames before it did is done; the connection closes.
    pub fn next(frames: *Frames) Error!?Frame {
        if (frames.cursor.isEmpty()) return if (frames.len == 0) error.NoFrames else null;
        const from = frames.cursor;
        errdefer frames.cursor = from;
        frames.type = .padding;
        const kind: Type = @fromBackingInt(try frames.cursor.number());
        frames.type = kind;
        if (from.rest.len - frames.cursor.rest.len != varint.encodedLen(@backingInt(kind))) return error.LongFrameType;
        const known = std.enums.tagName(Type, kind) != null;
        if (!known) return error.UnknownFrame;
        if (kind == .reset_stream_at and !frames.rules.takes_reset_stream_at) return error.UnknownFrame;
        if (!kind.isAllowedIn(frames.rules.in)) return error.FrameNotAllowed;
        if (kind.isServerOnly() and frames.rules.receiver == .server) return error.ServerOnlyFrame;
        const frame = try read(&frames.cursor, kind);
        try frame.check();
        const len = from.rest.len - frames.cursor.rest.len;
        if (frame == .datagram and len > frames.rules.max_datagram_frame_size) return error.DatagramTooLarge;
        frames.len = len;
        return frame;
    }
};

/// Reads what follows a frame's type.
fn read(cursor: *Cursor, kind: Type) Error!Frame {
    return switch (kind) {
        .padding => .{ .padding = readPadding(cursor) },
        .ping => .ping,
        .ack, .ack_ecn => .{ .ack = try .read(cursor, kind == .ack_ecn) },
        .reset_stream => .{ .reset_stream = .{ .stream = try readStream(cursor), .code = try cursor.number(), .final_size = try cursor.number() } },
        .reset_stream_at => .{ .reset_stream_at = .{
            .stream = try readStream(cursor),
            .code = try cursor.number(),
            .final_size = try cursor.number(),
            .reliable_size = try cursor.number(),
        } },
        .stop_sending => .{ .stop_sending = .{ .stream = try readStream(cursor), .code = try cursor.number() } },
        .crypto => .{ .crypto = .{ .offset = try cursor.number(), .data = try cursor.prefixed() } },
        .new_token => .{ .new_token = try cursor.prefixed() },
        .stream, .stream_fin, .stream_len, .stream_len_fin => .{ .stream = try readStreamFrame(cursor, kind) },
        .stream_off, .stream_off_fin, .stream_off_len, .stream_off_len_fin => .{ .stream = try readStreamFrame(cursor, kind) },
        .max_data => .{ .max_data = try cursor.number() },
        .max_stream_data => .{ .max_stream_data = .{ .stream = try readStream(cursor), .maximum = try cursor.number() } },
        .max_streams_bidi => .{ .max_streams = try readLimit(cursor, .bidirectional) },
        .max_streams_uni => .{ .max_streams = try readLimit(cursor, .unidirectional) },
        .data_blocked => .{ .data_blocked = try cursor.number() },
        .stream_data_blocked => .{ .stream_data_blocked = .{ .stream = try readStream(cursor), .maximum = try cursor.number() } },
        .streams_blocked_bidi => .{ .streams_blocked = try readLimit(cursor, .bidirectional) },
        .streams_blocked_uni => .{ .streams_blocked = try readLimit(cursor, .unidirectional) },
        .new_connection_id => .{ .new_connection_id = try readNewConnectionId(cursor) },
        .retire_connection_id => .{ .retire_connection_id = try cursor.number() },
        .path_challenge => .{ .path_challenge = (try cursor.array(8)).* },
        .path_response => .{ .path_response = (try cursor.array(8)).* },
        .connection_close => .{ .connection_close = .{
            .cause = .{ .transport = .{ .code = @fromBackingInt(try cursor.number()), .frame = @fromBackingInt(try cursor.number()) } },
            .reason = try cursor.prefixed(),
        } },
        .application_close => .{ .connection_close = .{ .cause = .{ .application = try cursor.number() }, .reason = try cursor.prefixed() } },
        .handshake_done => .handshake_done,
        .datagram => .{ .datagram = .{ .data = try readExtent(cursor, .rest), .extent = .rest } },
        .datagram_len => .{ .datagram = .{ .data = try readExtent(cursor, .counted), .extent = .counted } },
        _ => error.UnknownFrame,
    };
}

/// The rest of a row of PADDING frames, whose first was read.
fn readPadding(cursor: *Cursor) usize {
    const more = std.mem.findNone(u8, cursor.rest, &.{0}) orelse cursor.rest.len;
    cursor.rest = cursor.rest[more..];
    return 1 + more;
}

fn readStream(cursor: *Cursor) Cursor.Error!stream.StreamId {
    return .fromInt(try cursor.number());
}

fn readLimit(cursor: *Cursor, direction: stream.Direction) (Cursor.Error || error{TooManyStreams})!StreamLimit {
    const maximum = stream.StreamCount.init(try cursor.number()) catch |err| switch (err) {
        error.OutOfRange => return error.TooManyStreams,
    };
    return .{ .direction = direction, .maximum = maximum };
}

fn readStreamFrame(cursor: *Cursor, kind: Type) Cursor.Error!Stream {
    const flags = @backingInt(kind);
    const id = try readStream(cursor);
    const offset = if ((flags & stream_off_bit) == 0) 0 else try cursor.number();
    const extent: Extent = if ((flags & stream_len_bit) == 0) .rest else .counted;
    return .{ .stream = id, .offset = offset, .data = try readExtent(cursor, extent), .fin = (flags & stream_fin_bit) != 0, .extent = extent };
}

fn readNewConnectionId(cursor: *Cursor) (Cursor.Error || Unencodable)!NewConnectionId {
    const sequence = try cursor.number();
    const retire_prior_to = try cursor.number();
    const connection_id = ConnectionId.init(try cursor.take(try cursor.int(u8))) catch |err| switch (err) {
        error.ConnectionIdTooLong => return error.ConnectionIdLength,
    };
    const token = try cursor.array(ResetToken.len);
    return .{ .sequence = sequence, .retire_prior_to = retire_prior_to, .connection_id = connection_id, .reset_token = .{ .bytes = token.* } };
}

fn readExtent(cursor: *Cursor, extent: Extent) Cursor.Error![]const u8 {
    return switch (extent) {
        .counted => cursor.prefixed(),
        .rest => cursor.take(cursor.rest.len),
    };
}

fn endsInRange(offset: u62, data: []const u8) error{OffsetTooLarge}!void {
    if (data.len > std.math.maxInt(u62) - offset) return error.OffsetTooLarge;
}

fn writePrefixed(w: *Io.Writer, data: []const u8) Io.Writer.Error!void {
    try varint.write(w, @intCast(data.len)); // safe: no slice has 2^62 bytes
    try w.writeAll(data);
}

fn writeExtent(w: *Io.Writer, extent: Extent, data: []const u8) Io.Writer.Error!void {
    switch (extent) {
        .counted => try writePrefixed(w, data),
        .rest => try w.writeAll(data),
    }
}

fn prefixedLen(data: []const u8) usize {
    return varint.encodedLen(@intCast(data.len)) + data.len; // safe: no slice has 2^62 bytes
}

fn extentLen(extent: Extent, data: []const u8) usize {
    return switch (extent) {
        .counted => prefixedLen(data),
        .rest => data.len,
    };
}

/// The most bytes that fit in `room` with their length before them, null where the length does not.
fn countedData(room: usize) ?usize {
    if (room == 0) return null;
    var most: usize = 0;
    for ([_]struct { usize, usize }{ .{ 1, std.math.maxInt(u6) }, .{ 2, std.math.maxInt(u14) }, .{ 4, std.math.maxInt(u30) } }) |width| {
        const len, const holds = width;
        if (room >= len) most = @max(most, @min(room - len, holds));
    }
    return most;
}
