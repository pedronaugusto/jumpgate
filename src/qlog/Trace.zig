//! What one connection did, written down as qlog has it: the events of draft-ietf-quic-qlog-quic-events-16 in the form for
//! streams of draft-ietf-quic-qlog-main-schema-16, JSON text sequences. The connection puts records into the trace, and a
//! task of the program's takes them out with `follow` or `drain` and writes them wherever it likes.
//!
//! Neither waits for the other. Where the memory is full because the writer is slow or broken, whole events are left out,
//! and a `loglevel:warning` among the events says how many. The connection never learns of it.
const std = @import("std");
const aegis = @import("aegis");
const almanac = @import("almanac");
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const Ring = @import("Ring.zig");
const text = @import("text.zig");
const frames = @import("frames.zig");
const parameters_of = @import("parameters.zig");
const Instant = time.Instant;
const Span = time.Span;
const IpAddress = std.Io.net.IpAddress;
const Writer = std.Io.Writer;
const Json = text.Json;
const Hex = text.Hex;
const Milliseconds = text.Milliseconds;
const VersionName = text.VersionName;
const field = text.field;

/// No record is longer. Of a packet with more frames than that has room for, the rest are counted.
pub const max_record = 4096;
/// The least memory a trace works with. A busy connection writes that much in a few milliseconds.
pub const min_memory = 16 * 1024;
/// So many bytes may the title and the schemas have together, and so many schemas may there be.
const max_named = 512;
const max_schemas = 8;
/// What stays free behind a packet's frames, for what ends the record.
const after_frames = 128;
/// What the record takes that says how much was left out.
const max_notice = 256;
/// So many paths are known by a name at once.
const max_tuples = 8;

const separator = 0x1e;
const quic_schema = "urn:ietf:params:qlog:events:quic-16";
const loglevel_schema = "urn:ietf:params:qlog:events:loglevel";

pub const Options = struct {
    /// What the trace is called in its header.
    title: ?[]const u8 = null,
    /// The URIs of the schemas of the program's own events, which `note` writes.
    schemas: []const []const u8 = &.{},
};

pub const InitError = error{
    /// Less than `min_memory`.
    MemoryTooSmall,
    /// The title or a schema's URI is not UTF-8, or they are too long or too many.
    InvalidOptions,
};

/// How far the trace is. It holds one connection and never begins anew. `taken` is while one is made that is to have it.
/// `between` is after an attempt that a server's list of versions ended: the next one goes on with it.
const Stage = enum(u8) { unused, taken, begun, between, ended };

/// What a connection begins with.
pub const Start = struct {
    role: wire.Role,
    now: Instant,
    /// The calendar's time at `now`.
    wall: std.Io.Timestamp,
    /// Those this end speaks, and the one the client's first packet is in.
    versions: wire.VersionOrder,
    version: wire.SpokenVersion,
    /// The id the client first sent to, which both ends know.
    original: *const wire.ConnectionId,
    local_id: *const wire.ConnectionId,
    remote: Remote,
};

/// Where a datagram came from or goes: the peer's address, and the number of this end's way there.
pub const Remote = struct { address: *const IpAddress, via: u8 };

/// How a connection stands, in the order it goes through.
pub const State = enum { attempted, handshake_started, handshake_complete, handshake_confirmed, closing, draining, closed };

/// Why a packet was dropped.
pub const Drop = enum { rejected, unsupported, invalid, duplicate, connection_unknown, decryption_failure, keys_unavailable };

/// What a packet was found lost by.
pub const Loss = enum { reordering_threshold, time_threshold };

pub const Side = enum { sending, receiving };

/// Which keys, as `key_type` has them after the name of the end that seals with them.
pub const Keys = enum { initial_secret, handshake_secret, @"0rtt_secret", @"1rtt_secret" };
/// What changed them.
pub const KeyCause = enum { tls, remote_update, local_update };

pub const Migration = enum { migration_started, migration_abandoned, migration_complete };

pub const Sent = struct {
    /// Not sealed yet.
    finished: *const wire.packet.Finished,
    header: *const wire.packet.Header,
    number: wire.PacketNumber,
    /// The bytes its number takes.
    number_len: usize,
    to: Remote,
    is_probe: bool = false,
    is_mtu_probe: bool = false,
};

pub const Received = struct {
    sealed: *const wire.packet.Sealed,
    unmasked: *const wire.packet.Unmasked,
    number: wire.PacketNumber,
    /// The opened frames.
    payload: []const u8,
    from: Remote,
    /// Whether it waited for its keys.
    was_kept: bool,
};

/// The numbers a connection's recovery works with. Null is not known.
pub const Measures = struct {
    min_rtt: ?Milliseconds = null,
    smoothed_rtt: ?Milliseconds = null,
    latest_rtt: ?Milliseconds = null,
    rtt_variance: ?Milliseconds = null,
    pto_count: ?u16 = null,
    congestion_window: ?u64 = null,
    bytes_in_flight: ?u64 = null,
    ssthresh: ?u64 = null,
    /// In bits a second.
    pacing_rate: ?u64 = null,
};

/// What a connection's recovery is set to.
pub const RecoveryParameters = struct {
    reordering_threshold: u16,
    time_threshold: f32,
    /// In milliseconds.
    timer_granularity: u16,
    initial_rtt: Milliseconds,
    max_datagram_size: u32,
    initial_congestion_window: u64,
    minimum_congestion_window: u64,
    loss_reduction_factor: f32,
    persistent_congestion_threshold: u16,
    congestion_controller: []const u8,
};

/// Who ended a connection.
pub const Initiator = enum { local, remote };

/// How a connection ended.
pub const Closing = struct {
    initiator: ?Initiator = null,
    /// The transport's code, or the application's.
    code: ?wire.Code = null,
    application_code: ?u62 = null,
    reason: []const u8 = "",
    trigger: enum { idle_timeout, application, @"error", version_mismatch, stateless_reset, unspecified },

    pub fn jsonStringify(closing: Closing, json: *Json) Json.Error!void {
        try json.beginObject();
        if (closing.initiator) |initiator| try field(json, "initiator", initiator);
        if (closing.code) |code| {
            try field(json, "connection_error", text.ErrorName{ .code = code });
            try field(json, "error_code", @backingInt(code));
        }
        if (closing.application_code) |code| {
            try field(json, "application_error", "unknown");
            try field(json, "error_code", code);
        }
        try text.reason(json, closing.reason);
        try field(json, "trigger", closing.trigger);
        try json.endObject();
    }
};

/// The name of a path in the trace. The first has the empty one, which every event without a name belongs to.
pub const Tuple = struct {
    number: u64,

    pub fn jsonStringify(tuple: Tuple, json: *Json) Json.Error!void {
        if (tuple.number == 0) return json.write("");
        return json.print("\"{d}\"", .{tuple.number});
    }
};

/// A path that has a name.
pub const Known = struct { address: IpAddress, via: u8, tuple: Tuple };

/// An address and a port.
const Endpoint = struct {
    address: *const IpAddress,

    pub fn jsonStringify(endpoint: Endpoint, json: *Json) Json.Error!void {
        try json.beginObject();
        try json.objectField("ip");
        switch (endpoint.address.*) {
            .ip4 => |*ip4| {
                const b = &ip4.bytes;
                try json.print("\"{d}.{d}.{d}.{d}\"", .{ b[0], b[1], b[2], b[3] });
                try field(json, "port", ip4.port);
            },
            .ip6 => |*ip6| {
                var words: [8]u16 = undefined;
                for (&words, 0..) |*word, i| word.* = std.mem.readInt(u16, ip6.bytes[2 * i ..][0..2], .big);
                const w = &words;
                try json.print("\"{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}\"", .{ w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7] });
                try field(json, "port", ip6.port);
            },
        }
        try json.endObject();
    }
};

/// One end of a path, as far as it is known.
const TupleEnd = struct {
    address_v4: ?Endpoint = null,
    address_v6: ?Endpoint = null,
    connection_ids: ?[1]Hex = null,

    fn at(address: *const IpAddress) TupleEnd {
        return switch (address.*) {
            .ip4 => .{ .address_v4 = .{ .address = address } },
            .ip6 => .{ .address_v6 = .{ .address = address } },
        };
    }
};

/// The versions a server named, and at most `most` of them.
const VersionList = struct {
    negotiation: *const wire.invariant.Negotiation,

    const most = 32;

    pub fn jsonStringify(list: VersionList, json: *Json) Json.Error!void {
        try json.beginArray();
        var versions = list.negotiation.versions;
        for (0..most) |_| try json.write(VersionName{ .version = versions.next() orelse break });
        try json.endArray();
    }
};

/// A packet's type, as qlog names it.
pub const PacketType = enum { initial, handshake, @"0RTT", @"1RTT", retry, version_negotiation, unknown };

fn typeOf(kind: wire.packet.Type) PacketType {
    return switch (kind) {
        .initial => .initial,
        .zero_rtt => .@"0RTT",
        .handshake => .handshake,
        .one_rtt => .@"1RTT",
    };
}

/// A token in a packet's header.
pub const Token = struct {
    /// Whoever has a token can use it: only its length is told.
    raw: struct { length: usize },

    fn of(token: []const u8) ?Token {
        return if (token.len == 0) null else .{ .raw = .{ .length = token.len } };
    }
};

/// A packet's header.
pub const Header = struct {
    packet_type: PacketType = .unknown,
    spin_bit: ?bool = null,
    key_phase_bit: ?bool = null,
    packet_number_length: ?usize = null,
    packet_number: ?u62 = null,
    token: ?Token = null,
    version: ?VersionName = null,
    scid: ?Hex = null,
    dcid: ?Hex = null,

    /// What stands in the clear of a packet that is not opened.
    pub fn of(sealed: *const wire.packet.Sealed) Header {
        const is_long = sealed.version != null;
        return .{
            .packet_type = typeOf(sealed.type),
            .token = .of(sealed.token),
            .version = if (sealed.version) |version| .of(version) else null,
            .scid = if (is_long) .{ .bytes = sealed.source.slice() } else null,
            .dcid = .{ .bytes = sealed.destination.slice() },
        };
    }

    /// The header of a packet that holds no frames, or none that can be read.
    pub fn ofOther(packet: *const wire.packet.Packet) Header {
        return switch (packet.*) {
            .sealed => |*sealed| .of(sealed),
            .retry => |*retry| .ofRetry(retry),
            .negotiation => |*negotiation| .{
                .packet_type = .version_negotiation,
                .scid = .{ .bytes = negotiation.source },
                .dcid = .{ .bytes = negotiation.destination },
            },
            .unsupported => |*long| .{ .version = .{ .version = long.version }, .scid = .{ .bytes = long.source }, .dcid = .{ .bytes = long.destination } },
        };
    }

    fn ofRetry(retry: *const wire.packet.Retry) Header {
        return .{
            .packet_type = .retry,
            .token = .of(retry.token),
            .version = .of(retry.version),
            .scid = .{ .bytes = retry.source.slice() },
            .dcid = .{ .bytes = retry.destination.slice() },
        };
    }

    fn ofSent(packet: *const Sent) Header {
        var header: Header = .{ .packet_type = typeOf(packet.finished.type), .packet_number = packet.number.int(), .packet_number_length = packet.number_len };
        switch (packet.header.*) {
            .initial => |*initial| {
                header.token = .of(initial.token);
                header.version = .of(initial.version);
                header.scid = .{ .bytes = initial.source.slice() };
                header.dcid = .{ .bytes = initial.destination.slice() };
            },
            .zero_rtt, .handshake => |*ids| {
                header.version = .of(ids.version);
                header.scid = .{ .bytes = ids.source.slice() };
                header.dcid = .{ .bytes = ids.destination.slice() };
            },
            .one_rtt => |*short| {
                header.spin_bit = short.spin;
                header.key_phase_bit = short.key_phase == 1;
                header.dcid = .{ .bytes = short.destination.slice() };
            },
        }
        return header;
    }
};

const Raw = struct { length: ?usize = null, payload_length: ?usize = null };

/// A packet's frames, still as bytes, and by what they are read.
const Payload = struct {
    bytes: []const u8,
    in: wire.packet.Type,
    receiver: wire.Role,
    exponent: ?wire.ack.DelayExponent,

    /// Writes as many as there is room for, and counts the others.
    fn write(payload: *const Payload, json: *Json) Json.Error!void {
        try json.objectField("frames");
        try json.beginArray();
        var walk: wire.Frames = .init(payload.bytes, .{
            .in = payload.in,
            .receiver = payload.receiver,
            .max_datagram_frame_size = std.math.maxInt(u62),
            .takes_reset_stream_at = true,
        });
        var left_out: usize = 0;
        while (true) {
            const next = walk.next() catch |err| {
                // The connection ends by it. Nothing behind it can be read.
                if (err == error.UnknownFrame and left_out == 0) try frames.writeUnknown(json, walk.type);
                break;
            };
            const frame = next orelse break;
            if (left_out > 0) {
                left_out += 1;
                continue;
            }
            const before = json.*;
            const end_before = json.writer.end;
            const is_written = if (frames.write(json, &frame, walk.len, payload.exponent)) true else |err| switch (err) {
                error.WriteFailed => false,
            };
            if (is_written and json.writer.end + after_frames <= json.writer.buffer.len) continue;
            json.* = before;
            json.writer.end = end_before;
            left_out = 1;
        }
        try json.endArray();
        if (left_out > 0) try field(json, "frames_left_out", left_out);
    }
};

const PacketEvent = struct {
    header: Header,
    raw: Raw,
    tuple: ?Tuple = null,
    trigger: ?[]const u8 = null,
    is_mtu_probe: bool = false,
    payload: ?Payload = null,

    pub fn jsonStringify(event: PacketEvent, json: *Json) Json.Error!void {
        try json.beginObject();
        try field(json, "header", event.header);
        try field(json, "raw", event.raw);
        if (event.tuple) |tuple| try field(json, "tuple", tuple);
        if (event.trigger) |trigger| try field(json, "trigger", trigger);
        if (event.is_mtu_probe) try field(json, "is_mtu_probe_packet", true);
        if (event.payload) |*payload| try payload.write(json);
        try json.endObject();
    }
};

const KeyType = struct {
    owner: wire.Role,
    keys: Keys,

    pub fn jsonStringify(kind: KeyType, json: *Json) Json.Error!void {
        return json.print("\"{t}_{t}\"", .{ kind.owner, kind.keys });
    }
};

/// The calendar's time, as RFC 3339 writes it.
const Wall = struct {
    utc: almanac.DateTime,

    /// Null for a time RFC 3339 cannot write, whose years are 0 to 9999.
    fn of(wall: std.Io.Timestamp) ?Wall {
        const whole = almanac.instant.convert(aegis.units.Instant(.real, .millisecond, i64), almanac.Timestamp.fromTimestamp(wall, .exact), .floor) catch return null;
        const utc = almanac.instant.toDateTime(whole, .utc) catch return null;
        return if (utc.date.year.compare(.literal(0)) == .lt) null else .{ .utc = utc };
    }

    pub fn jsonStringify(wall: Wall, json: *Json) Json.Error!void {
        return json.print("\"{f}Z\"", .{wall.utc});
    }
};

/// The schemas of the events there may be: the standard's two and the program's.
const Schemas = struct {
    own: []const []const u8,

    pub fn jsonStringify(schemas: Schemas, json: *Json) Json.Error!void {
        try json.beginArray();
        try json.write(quic_schema);
        try json.write(loglevel_schema);
        for (schemas.own) |uri| try json.write(uri);
        try json.endArray();
    }
};

/// The connection's moment. It sets it with every call that says what time it is.
now: Instant = .epoch,
/// Private: the rest. All but `ring` and `stage` is the connection's alone until `stage` is `ended`.
options: Options,
ring: Ring,
stage: aegis.Atomic(Stage) = .init(.unused),
/// What `stage` was before it was `taken`.
was: Stage = .unused,
started: Instant = .epoch,
role: wire.Role = .client,
versions: wire.VersionOrder = .{},
/// Where a record is made before it is put into the ring whole.
draft: [max_record]u8 = undefined,
/// The events that found no room, since the last notice of them.
left_out: u64 = 0,
state: ?State = null,
is_closed: bool = false,
tuples: [max_tuples]?Known = @splat(null),
tuple_count: u64 = 0,
/// Which keys each end seals with now.
live: std.enums.EnumArray(wire.Role, std.enums.EnumSet(Keys)) = .initFill(.empty),
/// How often the 1-RTT keys changed.
key_phase: u64 = 0,
/// What each end's ACKs scale their delays by.
exponents: std.enums.EnumArray(wire.Role, wire.ack.DelayExponent) = .initFill(.literal(3)),
/// The last number that went in a 0-RTT packet.
last_early: ?u62 = null,
measures: Measures = .{},
congestion: ?[]const u8 = null,

const Trace = @This();

/// A trace for one connection. `memory` is where its records wait, at least `min_memory` of it. Both stay where they are
/// until `follow` has returned without an error, and so does what the options point to.
pub fn init(memory: []u8, options: Options) InitError!Trace {
    if (memory.len < min_memory) return error.MemoryTooSmall;
    if (options.schemas.len > max_schemas) return error.InvalidOptions;
    var named: usize = 0;
    if (options.title) |title| {
        if (!std.unicode.utf8ValidateSlice(title)) return error.InvalidOptions;
        named = title.len;
    }
    for (options.schemas) |uri| {
        if (!std.unicode.utf8ValidateSlice(uri)) return error.InvalidOptions;
        named +|= uri.len;
    }
    if (named > max_named) return error.InvalidOptions;
    return .{ .options = options, .ring = .init(memory) };
}

/// Writes what waits into `writer`, and does not flush it. One task at a time calls this or `follow`, beside the connection
/// or after it. What the writer refused is not sure to be written whole, and the next call goes on behind it.
pub fn drain(trace: *Trace, writer: *Writer) Writer.Error!void {
    const is_ended = trace.stage.load(.acquire) == .ended;
    try trace.empty(writer);
    // With the connection gone nobody else puts anything in.
    if (!is_ended or trace.left_out == 0) return;
    trace.tellLeftOut();
    try trace.empty(writer);
}

/// Writes the trace into `writer` as it grows, looking for more after each `pause`, and returns once the connection has let
/// go of the trace and all of it is written and flushed: at once where no connection ever took it. So it is called after
/// `connect` or `accept`, whether they failed or not.
///
/// A connection that ended with `Ending.other_version` has not let go: the next attempt goes on with its trace. An endpoint
/// ends that where it makes none. A program that drives `connection.Connection` itself does, with `giveUp`.
///
/// A writer that fails ends it with the writer's error, and so does a cancel, which a writer may have turned into an error
/// of its own. Then the connection may still have the trace, whose memory stays where it is: a second call waits for the
/// rest, and with a `std.Io.Writer.Discarding` it throws the rest away. Once this has returned without an error, the trace
/// and its memory are the program's again.
pub fn follow(trace: *Trace, io: std.Io, writer: *Writer, pause: Span) (Writer.Error || std.Io.Cancelable)!void {
    while (true) {
        // Read first: what came before the end is taken below.
        const stage = trace.stage.load(.acquire);
        if (stage == .unused) return;
        try trace.drain(writer);
        try writer.flush();
        if (stage == .ended) return;
        try io.sleep(pause.toIoDuration(), .awake);
    }
}

/// Takes what lies in the ring. It is at most two pieces, and what comes meanwhile may wait.
fn empty(trace: *Trace, writer: *Writer) Writer.Error!void {
    for (0..2) |_| {
        var left = trace.ring.pending().len;
        while (left > 0) {
            const count = try writer.write(trace.ring.pending()[0..left]);
            trace.ring.take(count);
            left -= count;
        }
    }
}

/// Writes an event of the program's own, at the connection's moment. The name has its schema's namespace before a colon;
/// `data` becomes a JSON object, as `std.json` writes a struct. What is in it is the program's responsibility: a trace is
/// read by people who are not to have keys, tokens or what users say. A number that is infinite becomes the string `inf` or
/// `-inf`, as one that is none becomes `nan`: JSON has neither.
pub fn note(trace: *Trace, comptime name: []const u8, data: anytype) void {
    comptime if (!isName(name)) @compileError("an event is called namespace:name, in lower case, digits and single underscores: " ++ name);
    comptime if (std.mem.startsWith(u8, name, "quic:")) @compileError("the connection writes quic's events itself: " ++ name);
    comptime if (@typeInfo(@TypeOf(data)) != .@"struct") @compileError("an event's data is a struct");
    const record = trace.make(name, data) orelse return;
    var room: [max_record]u8 = undefined;
    trace.add(quoteInfinite(record, &room) catch |err| switch (err) {
        error.WriteFailed => {
            trace.left_out +|= 1;
            return;
        },
    });
}

/// Whether `name` is as the schema wants an event's: `[a-z][a-z0-9]*(_[a-z0-9]+)*` on both sides of one colon.
pub fn isName(name: []const u8) bool {
    const colon = std.mem.findScalar(u8, name, ':') orelse return false;
    return isWord(name[0..colon]) and isWord(name[colon + 1 ..]);
}

fn isWord(word: []const u8) bool {
    if (word.len == 0 or !std.ascii.isLower(word[0]) or word[word.len - 1] == '_') return false;
    for (word[1..], word[0 .. word.len - 1]) |char, before| {
        if (char == '_' and before == '_') return false;
        if (char != '_' and !std.ascii.isLower(char) and !std.ascii.isDigit(char)) return false;
    }
    return true;
}

/// Ends the trace of an attempt that ended with `Ending.other_version`, where no other is made in that version: it is told as
/// closed for that, and `follow` returns. It does nothing where another has the trace already, or the trace has ended.
pub fn giveUp(trace: *Trace) void {
    if (trace.stage.cmpxchgStrong(.between, .taken, .acquire, .monotonic) != null) return;
    trace.closed(.{ .initiator = .local, .trigger = .version_mismatch });
    trace.enter(.closed);
    trace.stage.store(.ended, .release);
}

// What follows is the connection's side.

/// Takes the trace for a connection that is being made, and says whether that has it. `is_second` is one that begins in a
/// version a server named to the attempt before. `begin` or `giveBack` comes next.
pub fn claim(trace: *Trace, is_second: bool) bool {
    for ([_]Stage{ .unused, .between }) |free| {
        if (free == .between and !is_second) break;
        if (trace.stage.cmpxchgStrong(free, .taken, .acquire, .monotonic) != null) continue;
        trace.was = free;
        return true;
    }
    return false;
}

/// The connection that claimed the trace was not made: it is as it was before.
pub fn giveBack(trace: *Trace) void {
    aegis.assert.invariant(trace.stage.load(.monotonic) == .taken, "only what was claimed is given back");
    trace.stage.store(trace.was, .release);
}

/// The header, and the connection's beginning, after `claim`. An attempt in a version the server named goes on with the trace of the one
/// before it, and has no header of its own.
pub fn begin(trace: *Trace, start: *const Start) void {
    aegis.assert.invariant(trace.stage.load(.monotonic) == .taken, "a trace is claimed before it begins");
    const is_second = trace.was == .between;
    trace.now = start.now;
    trace.role = start.role;
    trace.versions = start.versions;
    if (!is_second) trace.started = start.now;
    trace.stage.store(.begun, .release);
    if (!is_second) {
        trace.writeHeader(start);
        const remote: TupleEnd = .at(start.remote.address);
        trace.write("quic:connection_started", .{
            .local = TupleEnd{ .connection_ids = .{.{ .bytes = start.local_id.slice() }} },
            .remote = remote,
        });
    }
    _ = trace.tupleOf(start.remote);
    const own: text.OwnVersions = .{ .order = &trace.versions };
    const chosen: VersionName = .of(start.version);
    switch (start.role) {
        .client => trace.write("quic:version_information", .{ .client_versions = own, .chosen_version = chosen }),
        .server => trace.write("quic:version_information", .{ .server_versions = own, .chosen_version = chosen }),
    }
}

/// The connection goes on in another version than it began in (RFC 9368 §2.3). A server says so in its parameters, which
/// were told before its client's had come.
pub fn versionIs(trace: *Trace, version: wire.SpokenVersion) void {
    trace.write("quic:version_information", .{ .chosen_version = VersionName.of(version) });
    if (trace.role == .client) return;
    const information: wire.Parameters.VersionInformation = .{ .chosen = version.number(), .available = trace.versions };
    trace.write("quic:parameters_set", .{ .initiator = "local", .version_information = text.Versions{ .information = &information } });
}

/// The server speaks another version of this end's than the attempt was in. The next attempt is in that, and goes on here.
pub fn pass(trace: *Trace) void {
    trace.keysDiscarded(.@"0rtt_secret");
    trace.keysDiscarded(.initial_secret);
    trace.last_early = null;
    trace.measures = .{};
    trace.congestion = null;
    trace.stage.store(.between, .release);
}

/// The connection lets go of the trace. Nothing is put into it any more.
pub fn end(trace: *Trace) void {
    if (trace.stage.load(.monotonic) != .begun) return;
    trace.enter(.closed);
    trace.stage.store(.ended, .release);
}

/// Each state is told once, and none that lies before the one it is in.
pub fn enter(trace: *Trace, new: State) void {
    if (trace.state) |old| if (@backingInt(new) <= @backingInt(old)) return;
    trace.write("quic:connection_state_updated", .{ .old = trace.state, .new = new });
    trace.state = new;
}

/// Told once.
pub fn closed(trace: *Trace, closing: Closing) void {
    if (trace.is_closed) return;
    trace.is_closed = true;
    trace.write("quic:connection_closed", closing);
}

/// The transport parameters one end has given. `owner` is that end.
pub fn parametersSet(trace: *Trace, owner: wire.Role, parameters: *const wire.Parameters) void {
    trace.exponents.set(owner, parameters.ack_delay_exponent);
    const Set = struct {
        is_local: bool,
        parameters: *const wire.Parameters,

        pub fn jsonStringify(set: @This(), json: *Json) Json.Error!void {
            try json.beginObject();
            try field(json, "initiator", if (set.is_local) "local" else "remote");
            try parameters_of.write(json, set.parameters);
            try json.endObject();
        }
    };
    trace.write("quic:parameters_set", Set{ .is_local = owner == trace.role, .parameters = parameters });
}

/// What a client remembers of the server's, and sends its early data by.
pub fn parametersRestored(trace: *Trace, parameters: *const wire.Parameters) void {
    const Restored = struct {
        parameters: *const wire.Parameters,

        pub fn jsonStringify(restored: @This(), json: *Json) Json.Error!void {
            try json.beginObject();
            try parameters_of.writeRestored(json, restored.parameters);
            try json.endObject();
        }
    };
    trace.write("quic:parameters_restored", Restored{ .parameters = parameters });
}

pub fn sent(trace: *Trace, packet: Sent) void {
    const kind = packet.finished.type;
    trace.noteType(kind);
    if (kind == .zero_rtt) trace.last_early = packet.number.int();
    const payload = packet.finished.payload();
    trace.write("quic:packet_sent", PacketEvent{
        .header = .ofSent(&packet),
        .raw = .{ .length = packet.finished.bytes.len, .payload_length = payload.len },
        .tuple = trace.nameOf(packet.to),
        .trigger = if (packet.is_probe) "pto_probe" else null,
        .is_mtu_probe = packet.is_mtu_probe,
        .payload = .{ .bytes = payload, .in = kind, .receiver = trace.role.peer(), .exponent = trace.exponentOf(trace.role, kind) },
    });
}

/// A packet that opened and is no copy.
pub fn received(trace: *Trace, packet: Received) void {
    const kind = packet.sealed.type;
    trace.noteType(kind);
    var header: Header = .of(packet.sealed);
    header.packet_number = packet.number.int();
    header.packet_number_length = packet.unmasked.number.len.bytes();
    if (kind == .one_rtt) {
        header.spin_bit = packet.unmasked.spin();
        header.key_phase_bit = packet.unmasked.keyPhase() == 1;
    }
    trace.write("quic:packet_received", PacketEvent{
        .header = header,
        .raw = .{ .length = packet.sealed.bytes.len, .payload_length = packet.payload.len },
        .tuple = trace.nameOf(packet.from),
        .trigger = if (packet.was_kept) "keys_available" else null,
        .payload = .{ .bytes = packet.payload, .in = kind, .receiver = trace.role, .exponent = trace.exponentOf(trace.role.peer(), kind) },
    });
}

/// A Retry the client follows.
pub fn receivedRetry(trace: *Trace, retry: *const wire.packet.Retry) void {
    trace.write("quic:packet_received", PacketEvent{
        .header = .ofRetry(retry),
        .raw = .{ .length = retry.covered.len + retry.tag.len, .payload_length = 0 },
    });
}

/// A server that does not speak the version of this end's first packet named its own. `chosen` is the one of them this end
/// goes on in, if it speaks any.
pub fn receivedVersions(trace: *Trace, negotiation: *const wire.invariant.Negotiation, chosen: ?wire.SpokenVersion) void {
    const list: VersionList = .{ .negotiation = negotiation };
    trace.write("quic:packet_received", .{
        .header = Header{ .packet_type = .version_negotiation, .scid = .{ .bytes = negotiation.source }, .dcid = .{ .bytes = negotiation.destination } },
        .supported_versions = list,
    });
    trace.write("quic:version_information", .{
        .client_versions = text.OwnVersions{ .order = &trace.versions },
        .server_versions = list,
        .chosen_version = if (chosen) |version| VersionName.of(version) else null,
    });
}

/// A packet nothing is done with. Its `remote` is as it came and proves nothing, so it gets no name.
pub fn dropped(trace: *Trace, header: Header, length: ?usize, remote: *const IpAddress, why: Drop) void {
    trace.write("quic:packet_dropped", .{
        .header = header,
        .raw = Raw{ .length = length },
        .details = .{ .remote = Endpoint{ .address = remote } },
        .trigger = why,
    });
}

/// A packet that waits for its keys.
pub fn buffered(trace: *Trace, kind: wire.packet.Type, length: usize) void {
    trace.write("quic:packet_buffered", .{
        .header = Header{ .packet_type = typeOf(kind) },
        .raw = Raw{ .length = length },
        .trigger = "keys_unavailable",
    });
}

pub fn lost(trace: *Trace, space: wire.packet_number.Space, number: u62, is_mtu_probe: bool, why: Loss) void {
    const is_early = if (trace.last_early) |last| number <= last else false;
    const kind: PacketType = switch (space) {
        .initial => .initial,
        .handshake => .handshake,
        .application => if (is_early) .@"0RTT" else .@"1RTT",
    };
    trace.write("quic:packet_lost", .{
        .header = Header{ .packet_type = kind, .packet_number = number },
        .is_mtu_probe_packet = is_mtu_probe,
        .trigger = why,
    });
}

/// One side of a stream opens or ends.
pub fn streamChanged(trace: *Trace, id: wire.StreamId, side: Side, new: enum { open, closed }) void {
    trace.write("quic:stream_state_updated", .{
        .stream_id = id.int(),
        .stream_type = id.direction(),
        .old = if (new == .open) "idle" else "open",
        .new = new,
        .stream_side = side,
        .trigger = if (new == .closed) null else @as(?[]const u8, if (id.initiator() == trace.role) "local" else "remote"),
    });
}

/// Both sides have the keys of the Initial packets at once.
pub fn initialKeys(trace: *Trace) void {
    trace.keysSet(.sending, .initial_secret);
    trace.keysSet(.receiving, .initial_secret);
}

/// The handshake gave keys, to send with or to receive with. They are not told.
pub fn keysSet(trace: *Trace, side: Side, keys: Keys) void {
    const owner = if (side == .sending) trace.role else trace.role.peer();
    trace.live.getPtr(owner).insert(keys);
    trace.writeKeys(owner, keys, .tls);
}

/// Both ends' 1-RTT keys gave way to the next.
pub fn keysAdvanced(trace: *Trace, why: KeyCause) void {
    trace.key_phase +|= 1;
    trace.writeKeys(trace.role, .@"1rtt_secret", why);
    trace.writeKeys(trace.role.peer(), .@"1rtt_secret", why);
}

fn writeKeys(trace: *Trace, owner: wire.Role, keys: Keys, why: KeyCause) void {
    trace.write("quic:key_updated", .{
        .key_type = KeyType{ .owner = owner, .keys = keys },
        .key_phase = if (keys == .@"1rtt_secret") trace.key_phase else @as(?u64, null),
        .trigger = why,
    });
}

/// Keys of both ends are gone, those there were.
pub fn keysDiscarded(trace: *Trace, keys: Keys) void {
    for (std.enums.values(wire.Role)) |owner| {
        const live = trace.live.getPtr(owner);
        if (!live.contains(keys)) continue;
        live.remove(keys);
        trace.write("quic:key_discarded", .{
            .key_type = KeyType{ .owner = owner, .keys = keys },
            .key_phase = if (keys == .@"1rtt_secret") trace.key_phase else @as(?u64, null),
        });
    }
}

/// The peer's keys from before the last change are gone.
pub fn oldKeysDiscarded(trace: *Trace) void {
    trace.write("quic:key_discarded", .{
        .key_type = KeyType{ .owner = trace.role.peer(), .keys = .@"1rtt_secret" },
        .key_phase = trace.key_phase -| 1,
    });
}

pub fn recoverySet(trace: *Trace, set: *const RecoveryParameters) void {
    trace.write("quic:recovery_parameters_set", set.*);
}

/// Tells those of the numbers that changed.
pub fn measured(trace: *Trace, measures: *const Measures) void {
    var news: Measures = .{};
    var is_new = false;
    inline for (@typeInfo(Measures).@"struct".field_names) |name| {
        const value = @field(measures, name);
        if (value != null and !std.meta.eql(value, @field(trace.measures, name))) {
            @field(news, name) = value;
            is_new = true;
        }
    }
    trace.measures = measures.*;
    if (is_new) trace.write("quic:recovery_metrics_updated", news);
}

/// The name of the congestion controller's state, which stays where it is.
pub fn congestionIs(trace: *Trace, name: []const u8) void {
    if (trace.congestion) |old| if (std.mem.eql(u8, old, name)) return;
    trace.write("quic:congestion_state_updated", .{ .old = trace.congestion, .new = name });
    trace.congestion = name;
}

/// The connection tries, leaves or takes the path to `remote`.
pub fn migrated(trace: *Trace, new: Migration, remote: Remote) void {
    trace.write("quic:migration_state_updated", .{ .new = new, .tuple = trace.tupleOf(remote) });
}

/// A packet's type may say how far the handshake is.
fn noteType(trace: *Trace, kind: wire.packet.Type) void {
    switch (kind) {
        .initial => trace.enter(.attempted),
        .handshake => trace.enter(.handshake_started),
        .zero_rtt, .one_rtt => {},
    }
}

/// What the ACKs in a packet of `owner`'s are scaled by. Before 1-RTT they say nothing of a delay.
fn exponentOf(trace: *const Trace, owner: wire.Role, kind: wire.packet.Type) ?wire.ack.DelayExponent {
    return if (kind == .one_rtt) trace.exponents.get(owner) else null;
}

/// The name of a path, null for the first, whose events need none.
fn nameOf(trace: *Trace, remote: Remote) ?Tuple {
    const tuple = trace.tupleOf(remote);
    return if (tuple.number == 0) null else tuple;
}

/// The name of a path. One that is new gets one, in an event of its own, and takes the place of the oldest.
fn tupleOf(trace: *Trace, remote: Remote) Tuple {
    for (&trace.tuples) |*slot| {
        const known = if (slot.*) |*one| one else continue;
        if (known.via == remote.via and known.address.eql(remote.address)) return known.tuple;
    }
    const tuple: Tuple = .{ .number = trace.tuple_count };
    trace.tuple_count +|= 1;
    const slot = &trace.tuples[@as(usize, @intCast(tuple.number % max_tuples))]; // safe: below max_tuples
    if (slot.*) |*old| trace.write("quic:tuple_assigned", .{ .tuple_id = old.tuple });
    slot.* = .{ .address = remote.address.*, .via = remote.via, .tuple = tuple };
    trace.write("quic:tuple_assigned", .{ .tuple_id = tuple, .tuple_remote = TupleEnd.at(remote.address) });
    return tuple;
}

fn writeHeader(trace: *Trace, start: *const Start) void {
    var writer: Writer = .fixed(&trace.draft);
    compose(&writer, .{
        .file_schema = "urn:ietf:params:qlog:file:sequential",
        .serialization_format = "application/qlog+json-seq",
        .title = trace.options.title,
        .trace = .{
            .common_fields = .{
                .group_id = Hex{ .bytes = start.original.slice() },
                .time_format = "relative_to_epoch",
                // The connection's own clock, whose zero means nothing to others.
                .reference_time = .{ .clock_type = "monotonic", .epoch = "unknown", .wall_clock_time = Wall.of(start.wall) },
            },
            .vantage_point = .{ .type = start.role },
            .implementation = .{ .name = "jumpgate" },
            .event_schemas = Schemas{ .own = trace.options.schemas },
        },
    }) catch |err| switch (err) {
        error.WriteFailed => aegis.assert.never("what a program may name fits into a record"),
    };
    _ = trace.ring.put(writer.buffered());
}

/// Writes one event, or counts it.
fn write(trace: *Trace, comptime name: []const u8, data: anytype) void {
    trace.add(trace.make(name, data) orelse return);
}

/// An event's record, in the draft. Null where it is too long for one, which is counted.
fn make(trace: *Trace, comptime name: []const u8, data: anytype) ?[]const u8 {
    var writer: Writer = .fixed(&trace.draft);
    compose(&writer, .{ .time = trace.elapsed(), .name = name, .data = data }) catch |err| switch (err) {
        error.WriteFailed => {
            trace.left_out +|= 1;
            return null;
        },
    };
    return writer.buffered();
}

/// Puts a record into the ring, or counts its event.
fn add(trace: *Trace, record: []const u8) void {
    // First the notice, so that the gap is where it was.
    if (trace.left_out > 0) {
        if (trace.ring.room() >= max_notice + record.len) trace.tellLeftOut();
        if (trace.left_out > 0) {
            trace.left_out +|= 1;
            return;
        }
    }
    if (!trace.ring.put(record)) trace.left_out +|= 1;
}

/// The moment of an event, from the connection's beginning on.
fn elapsed(trace: *const Trace) Milliseconds {
    return .of(time.between(trace.started, trace.now).raw());
}

/// Says how many events were left out. The count begins anew if there was room to say so.
fn tellLeftOut(trace: *Trace) void {
    var room: [max_notice]u8 = undefined;
    var writer: Writer = .fixed(&room);
    compose(&writer, .{
        .time = trace.elapsed(),
        .name = "loglevel:warning",
        .data = .{ .message = "the trace was full, and events were left out", .events_left_out = trace.left_out },
    }) catch |err| switch (err) {
        error.WriteFailed => aegis.assert.never("the notice is short"),
    };
    if (trace.ring.put(writer.buffered())) trace.left_out = 0;
}

/// `record` with quotes around each `inf` and `-inf` that stands there bare, as `std.json` writes an infinite number. It is
/// made in `room` where there is one.
fn quoteInfinite(record: []const u8, room: []u8) Writer.Error![]const u8 {
    if (std.mem.find(u8, record, "inf") == null) return record;
    var writer: Writer = .fixed(room);
    var rest = record;
    var is_in_string = false;
    while (rest.len > 0) {
        const infinite: ?[]const u8 = if (is_in_string) null else for ([_][]const u8{ "inf", "-inf" }) |word| {
            if (std.mem.startsWith(u8, rest, word)) break word;
        } else null;
        if (infinite) |word| {
            try writer.print("\"{s}\"", .{word});
            rest = rest[word.len..];
            continue;
        }
        // What is escaped ends no string.
        const len: usize = if (is_in_string and rest[0] == '\\') 2 else 1;
        if (rest[0] == '"') is_in_string = !is_in_string;
        try writer.writeAll(rest[0..len]);
        rest = rest[len..];
    }
    return writer.buffered();
}

/// One record: a separator, a JSON text and a line's end (RFC 7464).
fn compose(writer: *Writer, value: anytype) Writer.Error!void {
    try writer.writeByte(separator);
    var json: Json = .{ .writer = writer, .options = text.options };
    try json.write(value);
    try writer.writeByte('\n');
}
