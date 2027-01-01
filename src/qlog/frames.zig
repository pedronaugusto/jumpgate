//! A packet's frames as qlog has them (draft-ietf-quic-qlog-quic-events-16 §8.13): numbers and lengths, and neither the
//! data of a stream nor a token.
const wire = @import("../wire.zig");
const text = @import("text.zig");
const Json = text.Json;
const Error = Json.Error;
const field = text.field;

/// So many ranges of an ACK are written, the newest.
const max_ranges = 32;

/// How many bytes a frame has, and how many of them are its data.
const Raw = struct { length: usize, payload_length: ?usize = null };

/// Writes one frame, which took `len` bytes. `exponent` is the one its sender's ACKs are scaled by, null in a packet
/// whose ACKs say nothing of a delay.
pub fn write(json: *Json, frame: *const wire.Frame, len: usize, exponent: ?wire.ack.DelayExponent) Error!void {
    try json.beginObject();
    // The names of the frames are qlog's.
    try field(json, "frame_type", @tagName(frame.*));
    var payload_length: ?usize = null;
    switch (frame.*) {
        .padding, .ping, .handshake_done => {},
        .ack => |*ack| try writeAck(json, ack, exponent),
        .reset_stream => |*reset| {
            try field(json, "stream_id", reset.stream.int());
            try writeUnnamed(json, reset.code);
            try field(json, "final_size", reset.final_size);
        },
        .reset_stream_at => |*reset| {
            try field(json, "stream_id", reset.stream.int());
            try writeUnnamed(json, reset.code);
            try field(json, "final_size", reset.final_size);
            try field(json, "reliable_size", reset.reliable_size);
        },
        .stop_sending => |*stop| {
            try field(json, "stream_id", stop.stream.int());
            try writeUnnamed(json, stop.code);
        },
        .crypto => |*crypto| {
            try field(json, "offset", crypto.offset);
            payload_length = crypto.data.len;
        },
        // Whoever has it can use it: only its length is told.
        .new_token => |token| try field(json, "token", .{ .raw = .{ .length = token.len } }),
        .stream => |*stream| {
            try field(json, "stream_id", stream.stream.int());
            try field(json, "offset", stream.offset);
            try field(json, "fin", stream.fin);
            payload_length = stream.data.len;
        },
        .max_data => |maximum| try field(json, "maximum", maximum),
        .max_stream_data => |*limit| {
            try field(json, "stream_id", limit.stream.int());
            try field(json, "maximum", limit.maximum);
        },
        .max_streams => |*limit| {
            try field(json, "stream_type", limit.direction);
            try field(json, "maximum", limit.maximum.widen(u64));
        },
        .data_blocked => |limit| try field(json, "limit", limit),
        .stream_data_blocked => |*limit| {
            try field(json, "stream_id", limit.stream.int());
            try field(json, "limit", limit.maximum);
        },
        .streams_blocked => |*limit| {
            try field(json, "stream_type", limit.direction);
            try field(json, "limit", limit.maximum.widen(u64));
        },
        // Its reset token ends the connection for whoever has it: it is left out.
        .new_connection_id => |*new| {
            try field(json, "sequence_number", new.sequence);
            try field(json, "retire_prior_to", new.retire_prior_to);
            try field(json, "connection_id_length", new.connection_id.len());
            try field(json, "connection_id", text.Hex{ .bytes = new.connection_id.slice() });
        },
        .retire_connection_id => |sequence| try field(json, "sequence_number", sequence),
        // With a challenge's data a stranger could prove an address that is not the peer's.
        .path_challenge, .path_response => {},
        .connection_close => |*close| {
            switch (close.cause) {
                .transport => |*transport| {
                    try field(json, "error_space", "transport");
                    try field(json, "error", text.ErrorName{ .code = transport.code });
                    try field(json, "error_code", @backingInt(transport.code));
                    try field(json, "trigger_frame_type_value", @backingInt(transport.frame));
                },
                .application => |code| {
                    try field(json, "error_space", "application");
                    try writeUnnamed(json, code);
                },
            }
            try text.reason(json, close.reason);
        },
        .datagram => |*datagram| payload_length = datagram.data.len,
    }
    try field(json, "raw", Raw{ .length = len, .payload_length = payload_length });
    try json.endObject();
}

/// Writes a frame of a type nobody here knows. What follows it cannot be read.
pub fn writeUnknown(json: *Json, kind: wire.frame.Type) Error!void {
    return json.write(.{ .frame_type = "unknown", .frame_type_value = @backingInt(kind) });
}

/// An application's code. Its name is the application's affair.
fn writeUnnamed(json: *Json, code: u62) Error!void {
    try field(json, "error", "unknown");
    try field(json, "error_code", code);
}

fn writeAck(json: *Json, ack: *const wire.ack.Ack, exponent: ?wire.ack.DelayExponent) Error!void {
    if (exponent) |scale| try field(json, "ack_delay", text.Milliseconds.ofMicroseconds(ack.delay(scale).raw()));
    try json.objectField("acked_ranges");
    try json.beginArray();
    var ranges = ack.ranges();
    var left_out: usize = 0;
    var written: usize = 0;
    while (ranges.next()) |range| {
        if (written == max_ranges) {
            left_out += 1;
            continue;
        }
        written += 1;
        const smallest = range.smallest.int();
        const largest = range.largest.int();
        if (smallest == largest) try json.write(.{largest}) else try json.write(.{ smallest, largest });
    }
    try json.endArray();
    if (left_out > 0) try field(json, "ranges_left_out", left_out);
    const ecn = ack.ecn orelse return;
    try field(json, "ect1", ecn.ect1);
    try field(json, "ect0", ecn.ect0);
    try field(json, "ce", ecn.ce);
}
