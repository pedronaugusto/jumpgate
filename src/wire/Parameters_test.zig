const std = @import("std");
const shakedown = @import("shakedown");
const Parameters = @import("Parameters.zig");
const ConnectionId = @import("ConnectionId.zig");
const Code = @import("code.zig").Code;
const Role = @import("stream.zig").Role;
const Version = @import("version.zig").Version;
const Spoken = @import("version.zig").Spoken;
const hex = @import("../testing/hex.zig").hex;
const expect = shakedown.expect;
const gen = shakedown.gen;

/// The parameters in the ClientHello of RFC 9001 appendix A.2. The first has the largest number there is.
const client_hello = hex("0408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806048000ffff");
const token = "000102030405060708090a0b0c0d0e0f";
/// The ids a server always gives, and one of no bytes.
const server_ids = "000101" ++ "0f0102";
/// 192.0.2.1:443, no address of the other family, the id `aabb`.
const preferred = "0d2b" ++ "c000020101bb" ++ "000000000000000000000000000000000000" ++ "02aabb" ++ token;

const examples = [_][]const u8{
    client_hello,
    hex(server_ids ++ "0210" ++ token ++ "0302" ++ "45dc" ++ "0a0104" ++ "0b0119" ++ "0c00" ++ preferred ++ "0e0108" ++ "1000" ++ "2004" ++ "8000ffff" ++ "110c" ++ "6b3343cf" ++ "00000001" ++ "6b3343cf"),
    // An unknown one, twice, with a value that would be no number.
    hex("0f00" ++ "1b0200ff" ++ "1b0200ff"),
};

test "the parameters of RFC 9001 appendix A.2 are read" {
    const read: Parameters = try .read(client_hello, .client);
    const expected: Parameters = .{
        .initial_max_data = std.math.maxInt(u62),
        .initial_max_stream_data_bidi_local = 65_535,
        .initial_max_stream_data_bidi_remote = 65_535,
        .initial_max_stream_data_uni = 65_535,
        .initial_max_streams_bidi = .literal(16),
        .initial_max_streams_uni = .literal(16),
        .max_idle_timeout = .fromRaw(30_000),
        .initial_source_connection_id = try .init(hex("8394c8f03e515708")),
    };
    try expect.equalDeep(expected, read);
}

test "what only a server gives is read from one, and an absent one is its default" {
    const read: Parameters = try .read(examples[1], .server);
    try expect.equalSlices(u8, "\x01", read.original_destination_connection_id.?.slice());
    try expect.equalSlices(u8, "\x02", read.initial_source_connection_id.?.slice());
    try expect.equalSlices(u8, "", read.retry_source_connection_id.?.slice());
    try expect.equalSlices(u8, hex(token), &read.stateless_reset_token.?.bytes);
    try expect.equal(@as(u64, 1500), read.max_udp_payload_size.raw());
    try expect.equal(@as(u8, 4), read.ack_delay_exponent.raw());
    // 25 ms, given though it is the default.
    try expect.equal(@as(u16, 25), read.max_ack_delay.raw());
    try expect.equal(true, read.disable_active_migration);
    try expect.equal(@as(u64, 8), read.active_connection_id_limit.raw());
    try expect.equal(@as(u62, 65_535), read.max_datagram_frame_size);
    const address = read.preferred_address.?;
    try expect.equalDeep(std.Io.net.Ip4Address{ .bytes = .{ 192, 0, 2, 1 }, .port = 443 }, address.ip4.?);
    try std.testing.expect(address.ip6 == null);
    try expect.equalSlices(u8, hex("aabb"), address.connection_id.slice());
    try expect.equalSlices(u8, hex(token), &address.reset_token.bytes);

    const none: Parameters = try .read(hex(server_ids), .server);
    try expect.equal(@as(u64, 65_527), none.max_udp_payload_size.raw());
    try expect.equal(@as(u8, 3), none.ack_delay_exponent.raw());
    try expect.equal(@as(u16, 25), none.max_ack_delay.raw());
    try expect.equal(@as(u64, 2), none.active_connection_id_limit.raw());
    try expect.equal(@as(u62, 0), none.max_datagram_frame_size);
}

test "a parameter nobody here knows is passed over, whatever it holds" {
    const read: Parameters = try .read(examples[2], .client);
    try expect.equalDeep(Parameters{ .initial_source_connection_id = .empty }, read);
}

test "reset_stream_at says what it says by being there, and is absent otherwise" {
    const read: Parameters = try .read(hex("0f00" ++ "1d00"), .client);
    try std.testing.expect(read.reset_stream_at);
    var buffer: [Parameters.max_encoded_len]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try read.write(&w, .client);
    try expect.equalSlices(u8, hex("0f00" ++ "1d00"), w.buffered());
    const silent: Parameters = try .read(hex("0f00"), .client);
    try std.testing.expect(!silent.reset_stream_at);
}

test "the bounds are where the RFC puts them" {
    const allowed = [_][]const u8{
        hex("0f00" ++ "030244b0"), // 1200
        hex("0f00" ++ "0308ffffffffffffffff"),
        hex("0f00" ++ "0808d000000000000000"), // 2^60
        hex("0f00" ++ "0908d000000000000000"),
        hex("0f00" ++ "0a0114"), // 20
        hex("0f00" ++ "0b027fff"), // 2^14-1
        hex("0f00" ++ "0e0102"),
        // A number may take more bytes than it needs.
        hex("0f00" ++ "0a024003"),
    };
    for (allowed) |bytes| _ = try Parameters.read(bytes, .client);
}

test "each refusal is one of its own, and all close the connection with one code" {
    const cases = [_]struct { Parameters.Error, Role, []const u8 }{
        .{ error.OutOfRange, .client, hex("0f00" ++ "030244af") }, // 1199
        .{ error.OutOfRange, .client, hex("0f00" ++ "0808d000000000000001") },
        .{ error.OutOfRange, .client, hex("0f00" ++ "0908d000000000000001") },
        .{ error.OutOfRange, .client, hex("0f00" ++ "0a0115") },
        .{ error.OutOfRange, .client, hex("0f00" ++ "0a024103") }, // 259, which is not 3
        .{ error.OutOfRange, .client, hex("0f00" ++ "0b0480004000") },
        .{ error.OutOfRange, .client, hex("0f00" ++ "0e0101") },
        .{ error.WrongLength, .client, hex("0f00" ++ "0400") },
        .{ error.WrongLength, .client, hex("0f00" ++ "040140") },
        .{ error.WrongLength, .client, hex("0f00" ++ "04020101") },
        .{ error.WrongLength, .client, hex("0f00" ++ "0c0101") },
        .{ error.WrongLength, .client, hex("0f00" ++ "1d0100") },
        .{ error.WrongLength, .server, hex(server_ids ++ "0211" ++ token ++ "00") },
        .{ error.Truncated, .server, hex(server_ids ++ "020f" ++ "000102030405060708090a0b0c0d0e") },
        .{ error.Truncated, .client, hex("0f05" ++ "01") },
        .{ error.Truncated, .client, hex("0f") },
        .{ error.ConnectionIdTooLong, .client, hex("0f15" ++ token ++ "0001020304") },
        .{ error.DuplicateParameter, .client, hex("0f00" ++ "040101" ++ "040101") },
        .{ error.DuplicateParameter, .client, hex("0f00" ++ "0c00" ++ "0c00") },
        .{ error.DuplicateParameter, .client, hex("0f00" ++ "200101" ++ "200101") },
        .{ error.DuplicateParameter, .client, hex("0f00" ++ "1d00" ++ "1d00") },
        .{ error.MissingConnectionId, .client, "" },
        .{ error.MissingConnectionId, .server, hex("0f00") },
        .{ error.MissingConnectionId, .server, hex("0000") },
        .{ error.ServerOnlyParameter, .client, hex("0f00" ++ "0000") },
        .{ error.ServerOnlyParameter, .client, hex("0f00" ++ "0210" ++ token) },
        .{ error.ServerOnlyParameter, .client, hex("0f0101" ++ preferred) },
        .{ error.ServerOnlyParameter, .client, hex("0f00" ++ "1000") },
        // Versions: no bytes, half a version, no version by number 0, and a client's chosen one that it does not list.
        .{ error.WrongLength, .client, hex("0f00" ++ "1100") },
        .{ error.WrongLength, .client, hex("0f00" ++ "1106" ++ "00000001" ++ "0000") },
        .{ error.OutOfRange, .server, hex(server_ids ++ "1104" ++ "00000000") },
        .{ error.OutOfRange, .client, hex("0f00" ++ "110c" ++ "00000001" ++ "00000001" ++ "00000000") },
        .{ error.ChosenVersionNotListed, .client, hex("0f00" ++ "1104" ++ "00000001") },
        .{ error.ChosenVersionNotListed, .client, hex("0f00" ++ "1108" ++ "00000001" ++ "6b3343cf") },
        .{ error.ChosenVersionNotListed, .client, hex("0f00" ++ "1108" ++ "00000005" ++ "00000006") },
        .{ error.DuplicateParameter, .server, hex(server_ids ++ "1104" ++ "00000001" ++ "1104" ++ "00000001") },
        // A server without an id of its own, and an address without one.
        .{ error.PreferredAddressWithoutId, .server, hex("0000" ++ "0f00" ++ preferred) },
        .{ error.PreferredAddressWithoutId, .server, hex(server_ids ++ "0d29" ++ "c000020101bb" ++ "000000000000000000000000000000000000" ++ "00" ++ token) },
    };
    for (cases) |case| {
        const err, const sender, const bytes = case;
        try expect.failure(err, Parameters.read(bytes, sender));
        try expect.equal(Code.transport_parameter_error, Parameters.codeOf(err));
    }
}

test "the versions of a client and of a server are read in their order, unknown ones told apart" {
    const of_client: Parameters = try .read(hex("0f00" ++ "1118" ++ "00000001" ++ "1a2a3a4a" ++ "6b3343cf" ++ "ff00001d" ++ "00000001" ++ "6b3343cf"), .client);
    const listed = of_client.version_information.?;
    try expect.equal(Version.v1, listed.chosen);
    try expect.equalSlices(Spoken, &.{ .v2, .v1 }, listed.available.slice());
    try expect.equalDeep(@as(?Version, @fromBackingInt(@as(u32, 0x1a2a3a4a))), listed.other);
    // A server may list none, and need not list the one it chose.
    for ([_][]const u8{ hex(server_ids ++ "1104" ++ "6b3343cf"), hex(server_ids ++ "1108" ++ "6b3343cf" ++ "00000001") }, 0..) |bytes, count| {
        const of_server: Parameters = try .read(bytes, .server);
        try expect.equal(Version.v2, of_server.version_information.?.chosen);
        try expect.equal(count, of_server.version_information.?.available.slice().len);
    }
    // A client's version nobody here speaks is no refusal by itself, as long as the client lists it.
    const strange: Parameters = try .read(hex("0f00" ++ "110c" ++ "00000005" ++ "00000006" ++ "00000005"), .client);
    try expect.equalDeep(@as(?Version, strange.version_information.?.chosen), strange.version_information.?.other);
}

test "the versions are written as RFC 9368 lays them out" {
    const said: Parameters = .{
        .initial_source_connection_id = .empty,
        .version_information = .{ .chosen = .v1, .available = try .init(&.{ .v2, .v1 }) },
    };
    var buffer: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try said.write(&w, .client);
    try expect.equalSlices(u8, hex("0f00" ++ "110c" ++ "00000001" ++ "6b3343cf" ++ "00000001"), w.buffered());
}

test "parameters that break a rule as a whole are not written" {
    var buffer: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    const none: Parameters = .{};
    try expect.failure(error.MissingConnectionId, none.write(&w, .client));
    const of_client: Parameters = .{ .initial_source_connection_id = .empty };
    try expect.failure(error.MissingConnectionId, of_client.write(&w, .server));
    const of_server: Parameters = .{ .initial_source_connection_id = .empty, .original_destination_connection_id = .empty };
    try expect.failure(error.ServerOnlyParameter, of_server.write(&w, .client));
    try expect.equal(@as(usize, 0), w.end);
    try of_client.write(&w, .client);
    try expect.equalSlices(u8, hex("0f00"), w.buffered());
}

test "the longest parameters there are fit the length named for them" {
    const full = std.math.maxInt(u62);
    const id: ConnectionId = try .init(&@as([20]u8, @splat(1)));
    const longest: Parameters = .{
        .original_destination_connection_id = id,
        .initial_source_connection_id = id,
        .retry_source_connection_id = id,
        .stateless_reset_token = .{ .bytes = @splat(2) },
        .preferred_address = .{ .connection_id = id, .reset_token = .{ .bytes = @splat(3) } },
        .max_idle_timeout = .fromRaw(std.math.maxInt(u64)),
        .max_udp_payload_size = .literal(full),
        .initial_max_data = full,
        .initial_max_stream_data_bidi_local = full,
        .initial_max_stream_data_bidi_remote = full,
        .initial_max_stream_data_uni = full,
        .initial_max_streams_bidi = .literal(1 << 60),
        .initial_max_streams_uni = .literal(1 << 60),
        .ack_delay_exponent = .literal(20),
        .max_ack_delay = .literal((1 << 14) - 1),
        .disable_active_migration = true,
        .active_connection_id_limit = .literal(full),
        .max_datagram_frame_size = full,
        .version_information = .{ .chosen = .v2, .available = try .init(&.{ .v1, .v2 }), .other = @fromBackingInt(@as(u32, 0x0a0a0a0a)) },
        .reset_stream_at = true,
    };
    var buffer: [Parameters.max_encoded_len]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try longest.write(&w, .server);
    const read: Parameters = try .read(w.buffered(), .server);
    // A timeout past what is sent is sent as the longest that can be.
    try expect.equal(@as(u64, full), read.max_idle_timeout.raw());
    try expect.equal(@as(u62, full), read.max_datagram_frame_size);
}

test "any parameters are read as they were written" {
    try shakedown.check(std.testing.allocator, {}, bothWays, .{ .cases = 2000 });
}

fn bothWays(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    const sender = gen.enumValue(s, Role);
    const written = try anyParameters(s, sender);
    var buffer: [Parameters.max_encoded_len]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try written.write(&w, sender);
    try expect.equalDeep(written, try Parameters.read(w.buffered(), sender));
}

test "what is remembered of a server's parameters fits its length, and holds as long as no limit is lower" {
    try shakedown.check(std.testing.allocator, {}, isRemembered, .{ .cases = 500 });
}

fn isRemembered(_: void, case: *shakedown.Case) !void {
    const said = try anyParameters(case.source, .server);
    const kept = said.remembered();
    var buffer: [Parameters.max_remembered_len]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try kept.write(&w, .server);
    try expect.equalDeep(kept, try Parameters.read(w.buffered(), .server));
    // What is one connection's alone is not in it (RFC 9000 §7.4.1).
    try std.testing.expect(kept.preferred_address == null and kept.stateless_reset_token == null and kept.retry_source_connection_id == null);
    try std.testing.expect(kept.version_information == null);
    try expect.equal(@as(usize, 0), kept.original_destination_connection_id.?.len() + kept.initial_source_connection_id.?.len());
    try expect.equal(@as(u16, 25), kept.max_ack_delay.raw());
    try expect.equal(@as(u8, 3), kept.ack_delay_exponent.raw());
    try std.testing.expect(said.holds(&kept));
    // The rest is.
    try expect.equal(said.initial_max_data, kept.initial_max_data);
    try expect.equal(said.disable_active_migration, kept.disable_active_migration);
    try expect.equal(said.reset_stream_at, kept.reset_stream_at);
    try std.testing.expect(said.max_idle_timeout.eql(kept.max_idle_timeout) and said.max_udp_payload_size.eql(kept.max_udp_payload_size));
    inline for (.{
        "initial_max_data",
        "initial_max_stream_data_bidi_local",
        "initial_max_stream_data_bidi_remote",
        "initial_max_stream_data_uni",
        "max_datagram_frame_size",
    }) |limit| {
        var more = kept;
        @field(more, limit) +|= 1;
        try expect.equal(@field(said, limit) == std.math.maxInt(u62), said.holds(&more));
    }
    inline for (.{ "initial_max_streams_bidi", "initial_max_streams_uni", "active_connection_id_limit" }) |limit| {
        var more = kept;
        @field(more, limit) = .clamp(@field(more, limit).raw() + 1);
        try expect.equal(@field(said, limit).eql(@field(more, limit)), said.holds(&more));
    }
    // Frames once taken are still taken (draft-ietf-quic-reliable-stream-reset-11 §3).
    var more = kept;
    more.reset_stream_at = true;
    try expect.equal(said.reset_stream_at, said.holds(&more));
}

fn anyId(s: *shakedown.Source, min: usize) !ConnectionId {
    var bytes: [ConnectionId.max_len]u8 = undefined;
    s.bytes(&bytes);
    return .init(bytes[0..gen.intRange(s, usize, min, bytes.len)]);
}

fn anyParameters(s: *shakedown.Source, sender: Role) !Parameters {
    var parameters: Parameters = .{
        .initial_source_connection_id = try anyId(s, 1),
        .max_idle_timeout = .fromRaw(gen.int(s, u62)),
        .max_udp_payload_size = .clamp(gen.int(s, u62)),
        .initial_max_data = gen.int(s, u62),
        .initial_max_stream_data_bidi_local = gen.int(s, u62),
        .initial_max_stream_data_bidi_remote = gen.int(s, u62),
        .initial_max_stream_data_uni = gen.int(s, u62),
        .initial_max_streams_bidi = .clamp(gen.int(s, u62)),
        .initial_max_streams_uni = .clamp(gen.int(s, u62)),
        .ack_delay_exponent = .clamp(gen.int(s, u8)),
        .max_ack_delay = .clamp(gen.int(s, u16)),
        .disable_active_migration = gen.boolean(s),
        .active_connection_id_limit = .clamp(gen.int(s, u62)),
        .max_datagram_frame_size = gen.int(s, u62),
        .reset_stream_at = gen.boolean(s),
    };
    if (gen.boolean(s)) parameters.version_information = .{
        .chosen = gen.enumValue(s, Spoken).number(),
        .available = try .init(if (gen.boolean(s)) &.{ .v1, .v2 } else &.{ .v2, .v1 }),
        .other = if (gen.boolean(s)) @fromBackingInt(@as(u32, 0x0a1a2a3a)) else null,
    };
    if (sender == .client) return parameters;
    parameters.original_destination_connection_id = try anyId(s, 0);
    if (gen.boolean(s)) parameters.retry_source_connection_id = try anyId(s, 0);
    if (gen.boolean(s)) parameters.stateless_reset_token = .{ .bytes = std.mem.toBytes(gen.int(s, u128)) };
    if (gen.boolean(s)) parameters.preferred_address = .{
        // Port 0 on no address stands for none.
        .ip4 = if (gen.boolean(s)) .{ .bytes = std.mem.toBytes(gen.int(s, u32)), .port = gen.intRange(s, u16, 1, 65_535) } else null,
        .ip6 = if (gen.boolean(s)) .{ .bytes = std.mem.toBytes(gen.int(s, u128)), .port = gen.intRange(s, u16, 1, 65_535) } else null,
        .connection_id = try anyId(s, 1),
        .reset_token = .{ .bytes = std.mem.toBytes(gen.int(s, u128)) },
    };
    return parameters;
}

test "each prefix of parameters, and any bytes, are refused by name or read as parameters that can be sent" {
    for (examples, [_]Role{ .client, .server, .client }) |example, sender| {
        for (0..example.len + 1) |cut| try readAndSent(example[0..cut], sender);
    }
    try shakedown.check(std.testing.allocator, {}, anyBytes, .{ .cases = 5000 });
}

fn anyBytes(_: void, case: *shakedown.Case) !void {
    var buffer: [512]u8 = undefined;
    const bytes = gen.mutated(case.source, &buffer, &examples);
    try readAndSent(bytes, gen.enumValue(case.source, Role));
}

fn readAndSent(bytes: []const u8, sender: Role) !void {
    const read = Parameters.read(bytes, sender) catch |err| return expect.equal(Code.transport_parameter_error, Parameters.codeOf(err));
    var buffer: [Parameters.max_encoded_len]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try read.write(&w, sender);
    try expect.equalDeep(read, try Parameters.read(w.buffered(), sender));
}
