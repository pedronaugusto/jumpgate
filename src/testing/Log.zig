//! A trace read back as a tool reads it: every record a JSON text of its own, and every event held against what
//! draft-ietf-quic-qlog-quic-events-16 says it may have.
const std = @import("std");
const Trace = @import("../qlog/Trace.zig");
const Value = std.json.Value;

/// The tests' memory.
const own = std.testing.allocator;

const Log = @This();

arena: std.heap.ArenaAllocator,
/// All of it, as it was written.
bytes: []const u8,
/// What was read of it, the header first.
records: []const Value,

/// Takes what waits in a trace.
pub fn of(trace: *Trace) !Log {
    var out: std.Io.Writer.Allocating = .init(own);
    defer out.deinit();
    try trace.drain(&out.writer);
    return read(out.written());
}

/// Reads the records of a JSON text sequence. Every one of them has to be whole.
pub fn read(bytes: []const u8) !Log {
    var arena: std.heap.ArenaAllocator = .init(own);
    errdefer arena.deinit();
    const memory = arena.allocator();
    const kept = try memory.dupe(u8, bytes);
    var records: std.ArrayList(Value) = .empty;
    var rest: []const u8 = kept;
    while (rest.len > 0) {
        if (rest[0] != 0x1e) return error.NoSeparator;
        const len = std.mem.findScalar(u8, rest, '\n') orelse return error.NoEnd;
        try records.append(memory, try std.json.parseFromSliceLeaky(Value, memory, rest[1..len], .{}));
        rest = rest[len + 1 ..];
    }
    return .{ .arena = arena, .bytes = kept, .records = records.items };
}

pub fn deinit(log: *Log) void {
    log.arena.deinit();
    log.* = undefined;
}

/// The data of the events of one name, first to last.
pub const Events = struct {
    left: []const Value,
    name: []const u8,

    pub fn next(events: *Events) ?Value {
        while (events.left.len > 0) {
            const record = events.left[0];
            events.left = events.left[1..];
            if (isText(at(record, "name"), events.name)) return at(record, "data");
        }
        return null;
    }
};

pub fn all(log: *const Log, name: []const u8) Events {
    return .{ .left = log.records, .name = name };
}

pub fn count(log: *const Log, name: []const u8) usize {
    var events = log.all(name);
    var many: usize = 0;
    while (events.next()) |_| many += 1;
    return many;
}

/// The data of the first event of this name.
pub fn first(log: *const Log, name: []const u8) !Value {
    var events = log.all(name);
    return events.next() orelse {
        std.debug.print("no {s}\n", .{name});
        return error.NoEvent;
    };
}

/// The data of the first event of this name that has `expected` at `path`.
pub fn with(log: *const Log, name: []const u8, path: []const u8, expected: []const u8) !Value {
    var events = log.all(name);
    while (events.next()) |data| if (isText(at(data, path), expected)) return data;
    std.debug.print("no {s} whose {s} is {s}\n", .{ name, path, expected });
    return error.NoEvent;
}

/// What lies at `path`, keys with a point between them. Null where nothing does.
pub fn at(value: Value, path: []const u8) ?Value {
    var here = value;
    var keys = std.mem.splitScalar(u8, path, '.');
    while (keys.next()) |key| {
        if (here != .object) return null;
        here = here.object.get(key) orelse return null;
    }
    return here;
}

pub fn isText(value: ?Value, expected: []const u8) bool {
    const there = value orelse return false;
    return there == .string and std.mem.eql(u8, there.string, expected);
}

pub fn expectText(value: Value, path: []const u8, expected: []const u8) !void {
    const there = at(value, path) orelse return error.NoField;
    if (there != .string) return error.NoText;
    try std.testing.expectEqualStrings(expected, there.string);
}

pub fn expectNumber(value: Value, path: []const u8, expected: f64) !void {
    const there = at(value, path) orelse return error.NoField;
    try std.testing.expectEqual(expected, realOf(there) orelse return error.NoNumber);
}

pub fn expectTrue(value: Value, path: []const u8) !void {
    const there = at(value, path) orelse return error.NoField;
    if (there != .bool or !there.bool) return error.NotTrue;
}

pub fn expectNone(value: Value, path: []const u8) !void {
    if (at(value, path) != null) return error.UnexpectedField;
}

fn realOf(value: Value) ?f64 {
    return switch (value) {
        .integer => |number| @floatFromInt(number),
        .float => |number| number,
        else => null,
    };
}

/// Holds every event against the draft: its name, that time does not go back, that each field is one it may have and of the
/// right kind, and that none is missing it must have. Events of a program's own are passed over.
pub fn check(log: *const Log) !void {
    if (log.records.len == 0) return error.NoHeader;
    var before: f64 = 0;
    for (log.records[1..]) |record| {
        if (record != .object or record.object.count() != 3) return error.NotAnEvent;
        const time = realOf(at(record, "time") orelse return error.NoTime) orelse return error.NoTime;
        if (time < before) return error.TimeWentBack;
        before = time;
        const name = at(record, "name") orelse return error.NoName;
        if (name != .string) return error.NoName;
        const data = at(record, "data") orelse return error.NoData;
        const event = find(&event_types, name.string) orelse {
            if (!std.mem.startsWith(u8, name.string, "quic:")) continue;
            std.debug.print("no event is called {s}\n", .{name.string});
            return error.UnknownEvent;
        };
        checkFields(event.fields, data) catch |err| {
            std.debug.print("  in {s}\n", .{event.name});
            return err;
        };
    }
}

/// What a field holds.
const Kind = union(enum) {
    /// Whole, and not below zero: above 2^53 it is a string.
    whole,
    real,
    boolean,
    text,
    hex,
    any,
    one_of: []const []const u8,
    object: []const Field,
    list: *const Kind,
    frame,
};

const Field = struct { key: []const u8, kind: Kind, is_required: bool = false };
const Type = struct { name: []const u8, fields: []const Field };

fn find(types: []const Type, name: []const u8) ?*const Type {
    for (types) |*one| if (std.mem.eql(u8, one.name, name)) return one;
    return null;
}

const CheckError = error{ NotAnObject, UnknownField, MissingField, WrongKind, UnknownFrame };

fn checkFields(fields: []const Field, value: Value) CheckError!void {
    if (value != .object) return error.NotAnObject;
    var entries = value.object.iterator();
    while (entries.next()) |entry| {
        const key = entry.key_ptr.*;
        const field = for (fields) |*one| {
            if (std.mem.eql(u8, one.key, key)) break one;
        } else {
            std.debug.print("{s} is no field\n", .{key});
            return error.UnknownField;
        };
        checkKind(field.kind, entry.value_ptr.*) catch |err| {
            std.debug.print("  at {s}\n", .{key});
            return err;
        };
    }
    for (fields) |*field| {
        if (!field.is_required or value.object.contains(field.key)) continue;
        std.debug.print("{s} is missing\n", .{field.key});
        return error.MissingField;
    }
}

fn checkKind(kind: Kind, value: Value) CheckError!void {
    switch (kind) {
        .any => {},
        .whole => switch (value) {
            .integer => |number| if (number < 0) return error.WrongKind,
            .string => |digits| _ = std.fmt.parseUnsigned(u64, digits, 10) catch return error.WrongKind,
            else => return error.WrongKind,
        },
        .real => if (realOf(value) == null) return error.WrongKind,
        .boolean => if (value != .bool) return error.WrongKind,
        .text => if (value != .string) return error.WrongKind,
        .hex => {
            if (value != .string or value.string.len % 2 != 0) return error.WrongKind;
            for (value.string) |digit| if (!std.ascii.isHex(digit) or std.ascii.isUpper(digit)) return error.WrongKind;
        },
        .one_of => |names| {
            for (names) |name| {
                if (isText(value, name)) return;
            }
            return error.WrongKind;
        },
        .object => |fields| return checkFields(fields, value),
        .list => |item| {
            if (value != .array) return error.WrongKind;
            for (value.array.items) |one| try checkKind(item.*, one);
        },
        .frame => {
            const name = at(value, "frame_type") orelse return error.MissingField;
            if (name != .string) return error.WrongKind;
            const frame = find(&frame_types, name.string) orelse {
                std.debug.print("no frame is called {s}\n", .{name.string});
                return error.UnknownFrame;
            };
            return checkFields(frame.fields, value);
        },
    }
}

// The draft's definitions. What a trace never has, as it would tell a secret, is not among them, so that it is refused:
// `data` in a `RawInfo` and in the frames of a path, `stateless_reset_token`, `preferred_address`, a key's `old`, `new` and
// `key`.

const initiators: Kind = .{ .one_of = &.{ "local", "remote" } };
const stream_types: Kind = .{ .one_of = &.{ "unidirectional", "bidirectional" } };
const version: Kind = .{ .object = &.{ .{ .key = "value", .kind = .hex }, .{ .key = "name", .kind = .{ .one_of = &.{ "v1", "v2", "reserved" } } } } };
const versions: Kind = .{ .list = &version };
const raw: Kind = .{ .object = &.{ .{ .key = "length", .kind = .whole }, .{ .key = "payload_length", .kind = .whole } } };
const raw_field: Field = .{ .key = "raw", .kind = raw };
const token: Kind = .{ .object = &.{ .{ .key = "type", .kind = .{ .one_of = &.{ "retry", "new_token" } } }, raw_field } };
const frame_list: Kind = .{ .list = &@as(Kind, .frame) };
const whole_list: Kind = .{ .list = &@as(Kind, .whole) };
const hex_list: Kind = .{ .list = &@as(Kind, .hex) };

const address: Kind = .{ .object = &.{ .{ .key = "ip", .kind = .text, .is_required = true }, .{ .key = "port", .kind = .whole, .is_required = true } } };
const path_end: Kind = .{ .object = &.{
    .{ .key = "address_v4", .kind = address },
    .{ .key = "address_v6", .kind = address },
    .{ .key = "connection_ids", .kind = hex_list },
} };

const packet_header: Kind = .{ .object = &.{
    .{ .key = "packet_type", .is_required = true, .kind = .{ .one_of = &.{ "initial", "handshake", "0RTT", "1RTT", "retry", "version_negotiation", "stateless_reset", "unknown" } } },
    .{ .key = "packet_type_value", .kind = .whole },
    .{ .key = "spin_bit", .kind = .boolean },
    .{ .key = "key_phase", .kind = .whole },
    .{ .key = "key_phase_bit", .kind = .boolean },
    .{ .key = "packet_number_length", .kind = .whole },
    .{ .key = "packet_number", .kind = .whole },
    .{ .key = "token", .kind = token },
    .{ .key = "version", .kind = version },
    .{ .key = "scil", .kind = .whole },
    .{ .key = "dcil", .kind = .whole },
    .{ .key = "scid", .kind = .hex },
    .{ .key = "dcid", .kind = .hex },
} };

const connection_states: Kind = .{ .one_of = &.{ "attempted", "handshake_started", "handshake_complete", "closed", "peer_validated", "early_write", "handshake_confirmed", "closing", "draining" } };
const stream_states: Kind = .{ .one_of = &.{ "idle", "open", "closed" } };
const migration_states: Kind = .{ .one_of = &.{ "migration_started", "migration_abandoned", "migration_complete" } };
const key_types: Kind = .{ .one_of = &.{
    "server_initial_secret", "client_initial_secret", "server_handshake_secret", "client_handshake_secret",
    "server_0rtt_secret",    "client_0rtt_secret",    "server_1rtt_secret",      "client_1rtt_secret",
} };
const key_causes: Kind = .{ .one_of = &.{ "tls", "remote_update", "local_update" } };

/// What a client keeps of a server's parameters, and what there is besides.
const kept_parameters = [_]Field{
    .{ .key = "disable_active_migration", .kind = .boolean },
    .{ .key = "max_idle_timeout", .kind = .whole },
    .{ .key = "max_udp_payload_size", .kind = .whole },
    .{ .key = "active_connection_id_limit", .kind = .whole },
    .{ .key = "initial_max_data", .kind = .whole },
    .{ .key = "initial_max_stream_data_bidi_local", .kind = .whole },
    .{ .key = "initial_max_stream_data_bidi_remote", .kind = .whole },
    .{ .key = "initial_max_stream_data_uni", .kind = .whole },
    .{ .key = "initial_max_streams_bidi", .kind = .whole },
    .{ .key = "initial_max_streams_uni", .kind = .whole },
    .{ .key = "max_datagram_frame_size", .kind = .whole },
    .{ .key = "grease_quic_bit", .kind = .boolean },
    .{ .key = "reset_stream_at", .kind = .boolean },
};
const other_parameters = [_]Field{
    .{ .key = "initiator", .kind = initiators, .is_required = true },
    .{ .key = "original_destination_connection_id", .kind = .hex },
    .{ .key = "initial_source_connection_id", .kind = .hex },
    .{ .key = "retry_source_connection_id", .kind = .hex },
    .{ .key = "ack_delay_exponent", .kind = .whole },
    .{ .key = "max_ack_delay", .kind = .whole },
    .{ .key = "version_information", .kind = .{ .object = &.{
        .{ .key = "chosen_version", .kind = version, .is_required = true },
        .{ .key = "available_versions", .kind = versions, .is_required = true },
    } } },
};

const event_types = [_]Type{
    .{ .name = "quic:connection_started", .fields = &.{
        .{ .key = "local", .kind = path_end, .is_required = true },
        .{ .key = "remote", .kind = path_end, .is_required = true },
    } },
    .{
        .name = "quic:connection_closed",
        .fields = &.{
            .{ .key = "initiator", .kind = initiators },
            .{ .key = "connection_error", .kind = .text },
            .{ .key = "application_error", .kind = .text },
            .{ .key = "error_code", .kind = .whole },
            .{ .key = "internal_code", .kind = .whole },
            .{ .key = "reason", .kind = .text },
            // Ours, as in a CONNECTION_CLOSE frame.
            .{ .key = "reason_bytes", .kind = .hex },
            .{ .key = "trigger", .kind = .{ .one_of = &.{ "idle_timeout", "application", "error", "version_mismatch", "stateless_reset", "aborted", "unspecified" } } },
        },
    },
    .{ .name = "quic:connection_state_updated", .fields = &.{
        .{ .key = "old", .kind = connection_states },
        .{ .key = "new", .kind = connection_states, .is_required = true },
    } },
    .{ .name = "quic:tuple_assigned", .fields = &.{
        .{ .key = "tuple_id", .kind = .text, .is_required = true },
        .{ .key = "tuple_remote", .kind = path_end },
        .{ .key = "tuple_local", .kind = path_end },
    } },
    .{ .name = "quic:version_information", .fields = &.{
        .{ .key = "server_versions", .kind = versions },
        .{ .key = "client_versions", .kind = versions },
        .{ .key = "chosen_version", .kind = version },
    } },
    .{ .name = "quic:parameters_set", .fields = &(kept_parameters ++ other_parameters) },
    .{ .name = "quic:parameters_restored", .fields = &kept_parameters },
    .{
        .name = "quic:packet_sent",
        .fields = &.{
            .{ .key = "header", .kind = packet_header, .is_required = true },
            .{ .key = "frames", .kind = frame_list },
            // Ours: how many frames had no room.
            .{ .key = "frames_left_out", .kind = .whole },
            .{ .key = "supported_versions", .kind = versions },
            raw_field,
            .{ .key = "is_mtu_probe_packet", .kind = .boolean },
            .{ .key = "tuple", .kind = .text },
            .{ .key = "trigger", .kind = .{ .one_of = &.{ "retransmit_reordered", "retransmit_timeout", "pto_probe", "retransmit_crypto", "cc_bandwidth_probe" } } },
        },
    },
    .{ .name = "quic:packet_received", .fields = &.{
        .{ .key = "header", .kind = packet_header, .is_required = true },
        .{ .key = "frames", .kind = frame_list },
        .{ .key = "frames_left_out", .kind = .whole },
        .{ .key = "supported_versions", .kind = versions },
        raw_field,
        .{ .key = "tuple", .kind = .text },
        .{ .key = "trigger", .kind = .{ .one_of = &.{"keys_available"} } },
    } },
    .{ .name = "quic:packet_dropped", .fields = &.{
        .{ .key = "header", .kind = packet_header },
        raw_field,
        .{ .key = "details", .kind = .any },
        .{ .key = "tuple", .kind = .text },
        .{ .key = "trigger", .kind = .{ .one_of = &.{ "internal_error", "rejected", "unsupported", "invalid", "duplicate", "connection_unknown", "decryption_failure", "keys_unavailable", "general" } } },
    } },
    .{ .name = "quic:packet_buffered", .fields = &.{
        .{ .key = "header", .kind = packet_header },
        raw_field,
        .{ .key = "tuple", .kind = .text },
        .{ .key = "trigger", .kind = .{ .one_of = &.{ "backpressure", "keys_unavailable" } } },
    } },
    .{ .name = "quic:stream_state_updated", .fields = &.{
        .{ .key = "stream_id", .kind = .whole, .is_required = true },
        .{ .key = "stream_type", .kind = stream_types },
        .{ .key = "old", .kind = stream_states },
        .{ .key = "new", .kind = stream_states, .is_required = true },
        .{ .key = "stream_side", .kind = .{ .one_of = &.{ "sending", "receiving" } }, .is_required = true },
        .{ .key = "trigger", .kind = initiators },
    } },
    .{ .name = "quic:migration_state_updated", .fields = &.{
        .{ .key = "old", .kind = migration_states },
        .{ .key = "new", .kind = migration_states, .is_required = true },
        .{ .key = "tuple", .kind = .text },
    } },
    .{ .name = "quic:key_updated", .fields = &.{
        .{ .key = "key_type", .kind = key_types, .is_required = true },
        .{ .key = "key_phase", .kind = .whole },
        .{ .key = "trigger", .kind = key_causes },
    } },
    .{ .name = "quic:key_discarded", .fields = &.{
        .{ .key = "key_type", .kind = key_types, .is_required = true },
        .{ .key = "key_phase", .kind = .whole },
        .{ .key = "trigger", .kind = key_causes },
    } },
    .{ .name = "quic:recovery_parameters_set", .fields = &.{
        .{ .key = "reordering_threshold", .kind = .whole },
        .{ .key = "time_threshold", .kind = .real },
        .{ .key = "timer_granularity", .kind = .whole, .is_required = true },
        .{ .key = "initial_rtt", .kind = .real },
        .{ .key = "max_datagram_size", .kind = .whole },
        .{ .key = "initial_congestion_window", .kind = .whole },
        .{ .key = "minimum_congestion_window", .kind = .whole },
        .{ .key = "loss_reduction_factor", .kind = .real },
        .{ .key = "persistent_congestion_threshold", .kind = .whole },
        .{ .key = "congestion_controller", .kind = .text },
        .{ .key = "congestion_controller_parameters", .kind = .any },
    } },
    .{ .name = "quic:recovery_metrics_updated", .fields = &.{
        .{ .key = "min_rtt", .kind = .real },
        .{ .key = "smoothed_rtt", .kind = .real },
        .{ .key = "latest_rtt", .kind = .real },
        .{ .key = "rtt_variance", .kind = .real },
        .{ .key = "pto_count", .kind = .whole },
        .{ .key = "congestion_window", .kind = .whole },
        .{ .key = "bytes_in_flight", .kind = .whole },
        .{ .key = "ssthresh", .kind = .whole },
        .{ .key = "packets_in_flight", .kind = .whole },
        .{ .key = "pacing_rate", .kind = .whole },
    } },
    .{ .name = "quic:congestion_state_updated", .fields = &.{
        .{ .key = "old", .kind = .text },
        .{ .key = "new", .kind = .text, .is_required = true },
        .{ .key = "trigger", .kind = .text },
    } },
    .{ .name = "quic:packet_lost", .fields = &.{
        .{ .key = "header", .kind = packet_header },
        .{ .key = "frames", .kind = frame_list },
        .{ .key = "is_mtu_probe_packet", .kind = .boolean },
        .{ .key = "tuple", .kind = .text },
        .{ .key = "trigger", .kind = .{ .one_of = &.{ "reordering_threshold", "time_threshold", "pto_expired" } } },
    } },
    .{
        .name = "loglevel:warning",
        .fields = &.{
            .{ .key = "code", .kind = .whole },
            .{ .key = "message", .kind = .text },
            // Ours.
            .{ .key = "events_left_out", .kind = .whole },
        },
    },
};

const frame_type: Field = .{ .key = "frame_type", .kind = .text, .is_required = true };
const stream_id: Field = .{ .key = "stream_id", .kind = .whole, .is_required = true };
const stream_type: Field = .{ .key = "stream_type", .kind = stream_types, .is_required = true };
const maximum: Field = .{ .key = "maximum", .kind = .whole, .is_required = true };
const limit: Field = .{ .key = "limit", .kind = .whole, .is_required = true };
const error_name: Field = .{ .key = "error", .kind = .text, .is_required = true };
const error_code: Field = .{ .key = "error_code", .kind = .whole };
const final_size: Field = .{ .key = "final_size", .kind = .whole, .is_required = true };
const sequence_number: Field = .{ .key = "sequence_number", .kind = .whole, .is_required = true };

const frame_types = [_]Type{
    .{ .name = "padding", .fields = &.{ frame_type, raw_field } },
    .{ .name = "ping", .fields = &.{ frame_type, raw_field } },
    .{
        .name = "ack",
        .fields = &.{
            frame_type,
            .{ .key = "ack_delay", .kind = .real },
            .{ .key = "acked_ranges", .kind = .{ .list = &whole_list } },
            // Ours: how many ranges had no room.
            .{ .key = "ranges_left_out", .kind = .whole },
            .{ .key = "ect1", .kind = .whole },
            .{ .key = "ect0", .kind = .whole },
            .{ .key = "ce", .kind = .whole },
            raw_field,
        },
    },
    .{ .name = "reset_stream", .fields = &.{ frame_type, stream_id, error_name, error_code, final_size, raw_field } },
    .{ .name = "reset_stream_at", .fields = &.{ frame_type, stream_id, error_name, error_code, final_size, .{ .key = "reliable_size", .kind = .whole, .is_required = true }, raw_field } },
    .{ .name = "stop_sending", .fields = &.{ frame_type, stream_id, error_name, error_code, raw_field } },
    .{ .name = "crypto", .fields = &.{ frame_type, .{ .key = "offset", .kind = .whole, .is_required = true }, .{ .key = "raw", .kind = raw, .is_required = true } } },
    .{ .name = "new_token", .fields = &.{ frame_type, .{ .key = "token", .kind = token, .is_required = true }, raw_field } },
    .{ .name = "stream", .fields = &.{ frame_type, stream_id, .{ .key = "offset", .kind = .whole }, .{ .key = "fin", .kind = .boolean }, raw_field } },
    .{ .name = "max_data", .fields = &.{ frame_type, maximum, raw_field } },
    .{ .name = "max_stream_data", .fields = &.{ frame_type, stream_id, maximum, raw_field } },
    .{ .name = "max_streams", .fields = &.{ frame_type, stream_type, maximum, raw_field } },
    .{ .name = "data_blocked", .fields = &.{ frame_type, limit, raw_field } },
    .{ .name = "stream_data_blocked", .fields = &.{ frame_type, stream_id, limit, raw_field } },
    .{ .name = "streams_blocked", .fields = &.{ frame_type, stream_type, limit, raw_field } },
    .{ .name = "new_connection_id", .fields = &.{
        frame_type,
        sequence_number,
        .{ .key = "retire_prior_to", .kind = .whole, .is_required = true },
        .{ .key = "connection_id_length", .kind = .whole },
        .{ .key = "connection_id", .kind = .hex, .is_required = true },
        raw_field,
    } },
    .{ .name = "retire_connection_id", .fields = &.{ frame_type, sequence_number, raw_field } },
    .{ .name = "path_challenge", .fields = &.{ frame_type, raw_field } },
    .{ .name = "path_response", .fields = &.{ frame_type, raw_field } },
    .{ .name = "connection_close", .fields = &.{
        frame_type,
        .{ .key = "error_space", .kind = .{ .one_of = &.{ "transport", "application" } } },
        .{ .key = "error", .kind = .text },
        error_code,
        .{ .key = "reason", .kind = .text },
        .{ .key = "reason_bytes", .kind = .hex },
        .{ .key = "trigger_frame_type", .kind = .text },
        .{ .key = "trigger_frame_type_value", .kind = .whole },
        raw_field,
    } },
    .{ .name = "handshake_done", .fields = &.{ frame_type, raw_field } },
    .{ .name = "datagram", .fields = &.{ frame_type, raw_field } },
    .{ .name = "unknown", .fields = &.{ frame_type, .{ .key = "frame_type_value", .kind = .whole, .is_required = true }, raw_field } },
};

/// Whether `value` is a frame as the draft has it.
pub fn checkFrame(value: Value) !void {
    return checkKind(.frame, value);
}
