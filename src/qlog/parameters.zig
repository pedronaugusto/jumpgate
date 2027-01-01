//! Transport parameters as qlog has them (draft-ietf-quic-qlog-quic-events-16 §5.2 and §5.3).
const std = @import("std");
const wire = @import("../wire.zig");
const text = @import("text.zig");
const Json = text.Json;
const field = text.field;

const Name = std.meta.FieldEnum(wire.Parameters);

/// Writes the fields of a `parameters_set` into an object that is begun.
pub fn write(json: *Json, parameters: *const wire.Parameters) Json.Error!void {
    inline for (comptime std.enums.values(Name)) |name| try writeOne(json, name, parameters);
}

/// Writes the fields of a `parameters_restored`: those a client keeps for early data.
pub fn writeRestored(json: *Json, parameters: *const wire.Parameters) Json.Error!void {
    inline for (comptime std.enums.values(Name)) |name| if (comptime isKept(name)) try writeOne(json, name, parameters);
}

fn writeOne(json: *Json, comptime name: Name, parameters: *const wire.Parameters) Json.Error!void {
    const key = @tagName(name);
    const value = &@field(parameters, key);
    switch (name) {
        .original_destination_connection_id, .initial_source_connection_id, .retry_source_connection_id => {
            if (value.*) |*id| try field(json, key, text.Hex{ .bytes = id.slice() });
        },
        // Whoever has a reset token can end the connection. The schema has no preferred address without one, so that is left
        // out whole.
        .stateless_reset_token, .preferred_address => {},
        .max_idle_timeout => try field(json, key, value.raw()),
        .max_udp_payload_size, .max_ack_delay, .active_connection_id_limit => try field(json, key, value.widen(u64)),
        .initial_max_streams_bidi, .initial_max_streams_uni, .ack_delay_exponent => try field(json, key, value.widen(u64)),
        .initial_max_data, .max_datagram_frame_size => try field(json, key, value.*),
        .initial_max_stream_data_bidi_local, .initial_max_stream_data_bidi_remote => try field(json, key, value.*),
        .initial_max_stream_data_uni, .disable_active_migration, .reset_stream_at => try field(json, key, value.*),
        .version_information => if (value.*) |*information| try field(json, key, text.Versions{ .information = information }),
    }
}

/// Whether a client remembers it from one connection to the next (RFC 9000 §7.4.1, and
/// draft-ietf-quic-reliable-stream-reset-11 §3).
fn isKept(name: Name) bool {
    return switch (name) {
        .original_destination_connection_id, .initial_source_connection_id, .retry_source_connection_id => false,
        .stateless_reset_token, .preferred_address, .ack_delay_exponent, .max_ack_delay, .version_information => false,
        .max_idle_timeout, .max_udp_payload_size, .active_connection_id_limit, .disable_active_migration => true,
        .initial_max_data, .initial_max_stream_data_bidi_local, .initial_max_stream_data_bidi_remote => true,
        .initial_max_stream_data_uni, .initial_max_streams_bidi, .initial_max_streams_uni, .max_datagram_frame_size => true,
        .reset_stream_at => true,
    };
}
