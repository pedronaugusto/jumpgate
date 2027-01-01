//! What JSON has no form of its own for, as qlog writes it (draft-ietf-quic-qlog-main-schema-16): bytes, times, error
//! codes, and the words of a peer.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");

pub const Json = std.json.Stringify;

/// So many bytes of a peer's words are written, and no more.
pub const max_words = 128;

/// How records are written: what is not there is left out, and a number that a double may not hold is a string.
pub const options: Json.Options = .{ .emit_null_optional_fields = false, .emit_nonportable_numbers_as_strings = true };

/// Bytes, as a hexstring.
pub const Hex = struct {
    bytes: []const u8,

    pub fn jsonStringify(hex: Hex, json: *Json) Json.Error!void {
        return json.print("\"{x}\"", .{hex.bytes});
    }
};

/// A time, written in milliseconds and with its nanoseconds.
pub const Milliseconds = struct {
    span: Nanoseconds,

    const Nanoseconds = aegis.units.Duration(.nanosecond, u64);
    const one: Nanoseconds = .literal("1ms");

    /// A length of time. One below zero is none.
    pub fn of(nanoseconds: i64) Milliseconds {
        return .{ .span = .fromRaw(@max(nanoseconds, 0)) };
    }

    pub fn ofMicroseconds(microseconds: u64) Milliseconds {
        return .{ .span = wire.ack.Microseconds.fromRaw(microseconds).convertClamped(.nanosecond, u64, .exact) };
    }

    pub fn jsonStringify(time: Milliseconds, json: *Json) Json.Error!void {
        const whole = time.span.ratio(one) catch aegis.assert.never("a millisecond has some length");
        const rest = time.span.mod(one) catch aegis.assert.never("a millisecond has some length");
        return json.print("{d}.{d:0>6}", .{ whole, rest.raw() });
    }
};

/// The name of a transport error code: a handshake's with its alert, and "unknown" for one RFC 9000 has no name for.
pub const ErrorName = struct {
    code: wire.Code,

    pub fn jsonStringify(name: ErrorName, json: *Json) Json.Error!void {
        if (name.code.alert()) |alert| return json.print("\"crypto_error_0x1{x:0>2}\"", .{alert});
        return json.write(std.enums.tagName(wire.Code, name.code) orelse "unknown");
    }
};

/// A version, with the name of one that is known here.
pub const VersionName = struct {
    version: wire.Version,

    pub fn of(version: wire.SpokenVersion) VersionName {
        return .{ .version = version.number() };
    }

    pub fn jsonStringify(name: VersionName, json: *Json) Json.Error!void {
        try json.beginObject();
        try json.objectField("value");
        try json.print("\"{x:0>8}\"", .{@backingInt(name.version)});
        if (name.version.spoken()) |spoken| try field(json, "name", spoken);
        if (name.version.isReserved()) try field(json, "name", "reserved");
        try json.endObject();
    }
};

/// The versions an endpoint of this package speaks, the one it likes best first.
pub const OwnVersions = struct {
    order: *const wire.VersionOrder,

    pub fn jsonStringify(own: OwnVersions, json: *Json) Json.Error!void {
        try json.beginArray();
        for (own.order.slice()) |version| try json.write(VersionName.of(version));
        try json.endArray();
    }
};

/// What an end says of its versions (RFC 9368 §3). Of those not spoken here one is known at most, and stands last.
pub const Versions = struct {
    information: *const wire.Parameters.VersionInformation,

    pub fn jsonStringify(versions: Versions, json: *Json) Json.Error!void {
        const information = versions.information;
        try json.beginObject();
        try field(json, "chosen_version", VersionName{ .version = information.chosen });
        try json.objectField("available_versions");
        try json.beginArray();
        for (information.available.slice()) |version| try json.write(VersionName.of(version));
        if (information.other) |version| try json.write(VersionName{ .version = version });
        try json.endArray();
        try json.endObject();
    }
};

pub fn field(json: *Json, comptime key: []const u8, value: anytype) Json.Error!void {
    try json.objectField(key);
    try json.write(value);
}

/// The words a peer gave with its end, and at most `max_words` bytes of them: as `reason`, or as `reason_bytes` where they
/// are not UTF-8. None are left out.
pub fn reason(json: *Json, words: []const u8) Json.Error!void {
    if (words.len == 0) return;
    if (!std.unicode.utf8ValidateSlice(words)) return field(json, "reason_bytes", Hex{ .bytes = words[0..@min(words.len, max_words)] });
    return field(json, "reason", words[0..wholeLen(words)]);
}

/// How much of `words`, which are UTF-8, is within `max_words` bytes and ends after a whole character.
fn wholeLen(words: []const u8) usize {
    if (words.len <= max_words) return words.len;
    var len: usize = max_words;
    // A byte that goes on with a character is never the first after the cut.
    while (len > 0 and (words[len] & 0xc0) == 0x80) len -= 1;
    return len;
}
