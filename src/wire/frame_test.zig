const std = @import("std");
const shakedown = @import("shakedown");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const stream = @import("stream.zig");
const Code = @import("code.zig").Code;
const ConnectionId = @import("ConnectionId.zig");
const hex = @import("../testing/hex.zig").hex;
const Frame = frame.Frame;
const Type = frame.Type;
const expect = shakedown.expect;
const gen = shakedown.gen;

const last = std.math.maxInt(u62);
/// The rules under which every frame may come.
const open: frame.Rules = .{ .in = .one_rtt, .receiver = .client, .max_datagram_frame_size = last, .takes_reset_stream_at = true };

/// One frame of every type, as RFC 9000 §19, RFC 9221 §4 and draft-ietf-quic-reliable-stream-reset-11 §4 lay it out.
const layouts = [_]struct { []const u8, Frame }{
    .{ hex("000000"), .{ .padding = 3 } },
    .{ hex("01"), .ping },
    .{ hex("0205010001"), .{ .ack = .{ .largest = .fromInt(5), .scaled_delay = 1, .first_range = 1, .range_count = 0, .encoded = "", .ecn = null } } },
    .{ hex("03050101000001010203"), .{ .ack = .{ .largest = .fromInt(5), .scaled_delay = 1, .first_range = 0, .range_count = 1, .encoded = "\x00\x01", .ecn = .{ .ect0 = 1, .ect1 = 2, .ce = 3 } } } },
    .{ hex("0404410040c8"), .{ .reset_stream = .{ .stream = .fromInt(4), .code = 0x100, .final_size = 200 } } },
    .{ hex("050607"), .{ .stop_sending = .{ .stream = .fromInt(6), .code = 7 } } },
    .{ hex("060002aabb"), .{ .crypto = .{ .offset = 0, .data = "\xaa\xbb" } } },
    .{ hex("0703010203"), .{ .new_token = "\x01\x02\x03" } },
    .{ hex("080161"), .{ .stream = .{ .stream = .fromInt(1), .data = "a", .extent = .rest } } },
    .{ hex("0901"), .{ .stream = .{ .stream = .fromInt(1), .data = "", .fin = true, .extent = .rest } } },
    .{ hex("0a010161"), .{ .stream = .{ .stream = .fromInt(1), .data = "a" } } },
    .{ hex("0b010161"), .{ .stream = .{ .stream = .fromInt(1), .data = "a", .fin = true } } },
    .{ hex("0c0109" ++ "61"), .{ .stream = .{ .stream = .fromInt(1), .offset = 9, .data = "a", .extent = .rest } } },
    .{ hex("0d0109" ++ "61"), .{ .stream = .{ .stream = .fromInt(1), .offset = 9, .data = "a", .fin = true, .extent = .rest } } },
    .{ hex("0e0109" ++ "0161"), .{ .stream = .{ .stream = .fromInt(1), .offset = 9, .data = "a" } } },
    .{ hex("0f0109" ++ "0161"), .{ .stream = .{ .stream = .fromInt(1), .offset = 9, .data = "a", .fin = true } } },
    .{ hex("104400"), .{ .max_data = 1024 } },
    .{ hex("11044400"), .{ .max_stream_data = .{ .stream = .fromInt(4), .maximum = 1024 } } },
    .{ hex("1209"), .{ .max_streams = .{ .direction = .bidirectional, .maximum = .literal(9) } } },
    .{ hex("13d000000000000000"), .{ .max_streams = .{ .direction = .unidirectional, .maximum = .literal(1 << 60) } } },
    .{ hex("1405"), .{ .data_blocked = 5 } },
    .{ hex("150405"), .{ .stream_data_blocked = .{ .stream = .fromInt(4), .maximum = 5 } } },
    .{ hex("1606"), .{ .streams_blocked = .{ .direction = .bidirectional, .maximum = .literal(6) } } },
    .{ hex("1707"), .{ .streams_blocked = .{ .direction = .unidirectional, .maximum = .literal(7) } } },
    .{ hex("18020104" ++ "01020304" ++ "000102030405060708090a0b0c0d0e0f"), .{ .new_connection_id = .{
        .sequence = 2,
        .retire_prior_to = 1,
        .connection_id = ConnectionId.init(&.{ 1, 2, 3, 4 }) catch |err| @compileError(@errorName(err)),
        .reset_token = .{ .bytes = .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 } },
    } } },
    .{ hex("1902"), .{ .retire_connection_id = 2 } },
    .{ hex("1a0102030405060708"), .{ .path_challenge = .{ 1, 2, 3, 4, 5, 6, 7, 8 } } },
    .{ hex("1b0102030405060708"), .{ .path_response = .{ 1, 2, 3, 4, 5, 6, 7, 8 } } },
    .{ hex("1c0a06026e6f"), .{ .connection_close = .{ .cause = .{ .transport = .{ .code = .protocol_violation, .frame = .crypto } }, .reason = "no" } } },
    .{ hex("1d410000"), .{ .connection_close = .{ .cause = .{ .application = 0x100 } } } },
    .{ hex("1e"), .handshake_done },
    .{ hex("2404410040c832"), .{ .reset_stream_at = .{ .stream = .fromInt(4), .code = 0x100, .final_size = 200, .reliable_size = 50 } } },
    .{ hex("306869"), .{ .datagram = .{ .data = "hi", .extent = .rest } } },
    .{ hex("31026869"), .{ .datagram = .{ .data = "hi" } } },
};

/// What the frames' bytes are, for the properties to start from.
const examples = blk: {
    var bytes: [layouts.len][]const u8 = undefined;
    for (&bytes, layouts) |*example, layout| example.* = layout[0];
    break :blk bytes;
};

test "a frame of every type is read and written as the RFCs lay it out" {
    var seen: u64 = 0;
    for (layouts) |layout| {
        const bytes, const value = layout;
        var frames: frame.Frames = .init(bytes, open);
        try expect.equalDeep(@as(?Frame, value), try frames.next());
        try expect.equal(bytes.len, frames.len);
        try expect.equal(value.kind(), frames.type);
        try std.testing.expect(try frames.next() == null);
        var buffer: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buffer);
        try value.write(&w);
        try expect.equalSlices(u8, bytes, w.buffered());
        try expect.equal(bytes.len, value.encodedLen());
        seen |= @as(u64, 1) << @intCast(@backingInt(value.kind())); // safe: every type that has a name is below 64
    }
    try expect.equal(std.enums.values(Type).len, @popCount(seen));
}

/// The first frame that is refused gives `err`, whose code is `code`, and the walk stays there.
fn expectRefusal(err: anyerror, code: Code, bytes: []const u8, rules: frame.Rules) !void {
    var frames: frame.Frames = .init(bytes, rules);
    while (true) {
        const found = frames.next() catch |given| {
            const left = frames.cursor.rest.len;
            try expect.equal(err, @as(anyerror, given));
            try expect.equal(code, frame.codeOf(given));
            try expect.failure(err, frames.next());
            return expect.equal(left, frames.cursor.rest.len);
        };
        if (found == null) return error.NothingRefused;
    }
}

test "each refusal is one of its own, and names the code of the RFC" {
    const cases = [_]struct { anyerror, Code, []const u8 }{
        .{ error.NoFrames, .protocol_violation, "" },
        // Types with no name, the first after a PING.
        .{ error.UnknownFrame, .frame_encoding_error, hex("011f") },
        .{ error.UnknownFrame, .frame_encoding_error, hex("32") },
        .{ error.UnknownFrame, .frame_encoding_error, hex("ffffffffffffffff") },
        // A PING, then a type of two bytes that has one.
        .{ error.Truncated, .frame_encoding_error, hex("0140") },
        // PING in two bytes and in eight, and a type with no name in four where two are enough.
        .{ error.LongFrameType, .protocol_violation, hex("4001") },
        .{ error.LongFrameType, .protocol_violation, hex("c000000000000001") },
        .{ error.LongFrameType, .protocol_violation, hex("80000100") },
        .{ error.NegativePacketNumber, .frame_encoding_error, hex("0205000006") },
        .{ error.OffsetTooLarge, .frame_encoding_error, hex("06ffffffffffffffff0161") },
        .{ error.OffsetTooLarge, .frame_encoding_error, hex("0c00ffffffffffffffff61") },
        // A byte more than the stream has.
        .{ error.ReliableSizeTooLarge, .frame_encoding_error, hex("2404000506") },
        .{ error.EmptyToken, .frame_encoding_error, hex("0700") },
        .{ error.TooManyStreams, .frame_encoding_error, hex("12d000000000000001") },
        .{ error.TooManyStreams, .frame_encoding_error, hex("13ffffffffffffffff") },
        .{ error.TooManyStreams, .frame_encoding_error, hex("16d000000000000001") },
        .{ error.TooManyStreams, .frame_encoding_error, hex("17d000000000000001") },
        .{ error.ConnectionIdLength, .frame_encoding_error, hex("18010000" ++ "000102030405060708090a0b0c0d0e0f") },
        .{ error.ConnectionIdLength, .frame_encoding_error, hex("18010015" ++ "000102030405060708090a0b0c0d0e0f" ++ "000102030405060708090a0b0c0d0e0f" ++ "0001020304") },
        .{ error.RetiredBeforeIssued, .frame_encoding_error, hex("18010201aa" ++ "000102030405060708090a0b0c0d0e0f") },
    };
    for (cases) |case| {
        const err, const code, const bytes = case;
        try expectRefusal(err, code, bytes, open);
    }
}

test "data may end at 2^62-1 and not past it" {
    var frames: frame.Frames = .init(hex("06fffffffffffffffe0161"), open);
    try expect.equal(@as(u62, last - 1), (try frames.next()).?.crypto.offset);
    frames = .init(hex("0c00ffffffffffffffff"), open);
    try expect.equal(@as(u62, last), (try frames.next()).?.stream.offset);
}

test "a reset may promise all of the stream or nothing of it" {
    for ([_][]const u8{ hex("2404000505"), hex("2404000500") }, [_]u62{ 5, 0 }) |bytes, reliable_size| {
        var frames: frame.Frames = .init(bytes, open);
        try expect.equal(reliable_size, (try frames.next()).?.reset_stream_at.reliable_size);
    }
}

test "an end that did not say it takes RESET_STREAM_AT does not know the frame" {
    const silent: frame.Rules = .{ .in = .one_rtt, .receiver = .client, .max_datagram_frame_size = last };
    try expectRefusal(error.UnknownFrame, .frame_encoding_error, hex("012404000505"), silent);
}

test "which frame a packet may carry is the RFC's table" {
    const Row = struct { from: u62, to: u62, in: []const packet.Type };
    const all: []const packet.Type = &.{ .initial, .zero_rtt, .handshake, .one_rtt };
    const application: []const packet.Type = &.{ .zero_rtt, .one_rtt };
    const table = [_]Row{
        .{ .from = 0x00, .to = 0x01, .in = all },
        .{ .from = 0x02, .to = 0x03, .in = &.{ .initial, .handshake, .one_rtt } },
        .{ .from = 0x04, .to = 0x05, .in = application },
        .{ .from = 0x06, .to = 0x06, .in = &.{ .initial, .handshake, .one_rtt } },
        .{ .from = 0x07, .to = 0x07, .in = &.{.one_rtt} },
        .{ .from = 0x08, .to = 0x18, .in = application },
        .{ .from = 0x19, .to = 0x19, .in = &.{.one_rtt} },
        .{ .from = 0x1a, .to = 0x1a, .in = application },
        .{ .from = 0x1b, .to = 0x1b, .in = &.{.one_rtt} },
        .{ .from = 0x1c, .to = 0x1c, .in = all },
        .{ .from = 0x1d, .to = 0x1d, .in = application },
        .{ .from = 0x1e, .to = 0x1e, .in = &.{.one_rtt} },
        .{ .from = 0x24, .to = 0x24, .in = application },
        .{ .from = 0x30, .to = 0x31, .in = application },
    };
    for (layouts) |layout| {
        const bytes, const value = layout;
        const kind = @backingInt(value.kind());
        const row = for (table) |row| {
            if (row.from <= kind and kind <= row.to) break row;
        } else return error.NoRow;
        for (all) |in| {
            const rules: frame.Rules = .{ .in = in, .receiver = .client, .max_datagram_frame_size = last, .takes_reset_stream_at = true };
            const allowed = std.mem.findScalar(packet.Type, row.in, in) != null;
            try expect.equal(allowed, value.kind().isAllowedIn(in));
            var frames: frame.Frames = .init(bytes, rules);
            if (allowed) {
                _ = try frames.next();
            } else {
                try expect.failure(error.FrameNotAllowed, frames.next());
                try expect.equal(value.kind(), frames.type);
            }
        }
    }
    try expect.equal(Code.protocol_violation, frame.codeOf(error.FrameNotAllowed));
}

test "a server refuses what only a server sends" {
    const rules: frame.Rules = .{ .in = .one_rtt, .receiver = .server };
    try expectRefusal(error.ServerOnlyFrame, .protocol_violation, hex("070161"), rules);
    try expectRefusal(error.ServerOnlyFrame, .protocol_violation, hex("1e"), rules);
}

test "a datagram frame is held to the size this end told, its type and length counted" {
    const bytes = hex("3103616263");
    const cases = [_]struct { u62, bool }{ .{ 0, false }, .{ 4, false }, .{ 5, true } };
    for (cases) |case| {
        const most, const taken = case;
        var frames: frame.Frames = .init(bytes, .{ .in = .one_rtt, .receiver = .client, .max_datagram_frame_size = most });
        if (taken) _ = try frames.next() else try expect.failure(error.DatagramTooLarge, frames.next());
    }
    try expect.equal(Code.protocol_violation, frame.codeOf(error.DatagramTooLarge));
}

test "a frame nobody would take is not written" {
    const cases = [_]struct { frame.Unencodable, Frame }{
        .{ error.EmptyToken, .{ .new_token = "" } },
        .{ error.ReliableSizeTooLarge, .{ .reset_stream_at = .{ .stream = .fromInt(0), .code = 0, .final_size = 5, .reliable_size = 6 } } },
        .{ error.OffsetTooLarge, .{ .crypto = .{ .offset = last, .data = "a" } } },
        .{ error.OffsetTooLarge, .{ .stream = .{ .stream = .fromInt(0), .offset = last, .data = "a" } } },
        .{ error.ConnectionIdLength, .{ .new_connection_id = .{ .sequence = 1, .retire_prior_to = 0, .connection_id = .empty, .reset_token = .{ .bytes = @splat(0) } } } },
        .{ error.RetiredBeforeIssued, .{ .new_connection_id = .{ .sequence = 1, .retire_prior_to = 2, .connection_id = try .init("a"), .reset_token = .{ .bytes = @splat(0) } } } },
    };
    for (cases) |case| {
        const err, const value = case;
        var buffer: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buffer);
        try expect.failure(err, value.write(&w));
        try expect.equal(@as(usize, 0), w.end);
    }
}

test "what asks for an acknowledgment, is in flight and probes, by RFC 9000 table 3" {
    for (std.enums.values(Type)) |kind| {
        const quiet = kind == .padding or kind == .ack or kind == .ack_ecn or kind == .connection_close or kind == .application_close;
        try expect.equal(!quiet, kind.isAckEliciting());
        try expect.equal(!quiet or kind == .padding, kind.isInFlight());
        const probing = kind == .padding or kind == .new_connection_id or kind == .path_challenge or kind == .path_response;
        try expect.equal(probing, kind.isProbing());
    }
}

test "each prefix of a frame is refused as cut short, but for one that runs to the packet's end" {
    for (layouts) |layout| {
        const bytes, const value = layout;
        for (1..bytes.len) |cut| {
            var frames: frame.Frames = .init(bytes[0..cut], open);
            const found = frames.next() catch |err| {
                try expect.equal(error.Truncated, err);
                continue;
            };
            const runs_on = switch (value) {
                .padding => true,
                .stream => |data| data.extent == .rest,
                .datagram => |message| message.extent == .rest,
                else => false,
            };
            try expect.equal(true, runs_on);
            try expect.equal(value.kind(), found.?.kind());
        }
    }
}

/// Any frame but an ACK, whose own tests draw it. One with data runs to the packet's end only where it may.
fn anyFrame(case: *shakedown.Case, may_run_on: bool) !Frame {
    const s = case.source;
    const id: stream.StreamId = .fromInt(gen.int(s, u62));
    const extent: frame.Extent = if (may_run_on and gen.boolean(s)) .rest else .counted;
    const data: []const u8 = try gen.string(s, case.gpa, .{ .kind = .bytes, .max_len = 100 });
    const limit: frame.StreamLimit = .{ .direction = gen.enumValue(s, stream.Direction), .maximum = .clamp(gen.int(s, u62)) };
    const offset = gen.intRange(s, u62, 0, last - 100);
    const size = gen.int(s, u62);
    return switch (gen.enumValue(s, std.meta.Tag(Frame))) {
        .ack, .ping => .ping,
        .padding => .{ .padding = gen.intRange(s, usize, 1, 40) },
        .reset_stream => .{ .reset_stream = .{ .stream = id, .code = gen.int(s, u62), .final_size = gen.int(s, u62) } },
        .reset_stream_at => .{ .reset_stream_at = .{ .stream = id, .code = gen.int(s, u62), .final_size = size, .reliable_size = gen.intRange(s, u62, 0, size) } },
        .stop_sending => .{ .stop_sending = .{ .stream = id, .code = gen.int(s, u62) } },
        .crypto => .{ .crypto = .{ .offset = offset, .data = data } },
        .new_token => .{ .new_token = if (data.len == 0) "token" else data },
        .stream => .{ .stream = .{ .stream = id, .offset = if (gen.boolean(s)) 0 else offset, .data = data, .fin = gen.boolean(s), .extent = extent } },
        .max_data => .{ .max_data = gen.int(s, u62) },
        .max_stream_data => .{ .max_stream_data = .{ .stream = id, .maximum = gen.int(s, u62) } },
        .max_streams => .{ .max_streams = limit },
        .data_blocked => .{ .data_blocked = gen.int(s, u62) },
        .stream_data_blocked => .{ .stream_data_blocked = .{ .stream = id, .maximum = gen.int(s, u62) } },
        .streams_blocked => .{ .streams_blocked = limit },
        .new_connection_id => .{ .new_connection_id = try anyNewId(s) },
        .retire_connection_id => .{ .retire_connection_id = gen.int(s, u62) },
        .path_challenge => .{ .path_challenge = std.mem.toBytes(gen.int(s, u64)) },
        .path_response => .{ .path_response = std.mem.toBytes(gen.int(s, u64)) },
        .connection_close => .{ .connection_close = .{ .cause = if (gen.boolean(s))
            .{ .application = gen.int(s, u62) }
        else
            .{ .transport = .{ .code = @fromBackingInt(gen.int(s, u62)), .frame = @fromBackingInt(gen.int(s, u62)) } }, .reason = data } },
        .handshake_done => .handshake_done,
        .datagram => .{ .datagram = .{ .data = data, .extent = extent } },
    };
}

fn anyNewId(s: *shakedown.Source) !frame.NewConnectionId {
    var bytes: [ConnectionId.max_len]u8 = undefined;
    s.bytes(&bytes);
    var token: [16]u8 = undefined;
    s.bytes(&token);
    const sequence = gen.int(s, u62);
    return .{
        .sequence = sequence,
        .retire_prior_to = gen.intRange(s, u62, 0, sequence),
        .connection_id = try .init(bytes[0..gen.intRange(s, usize, 1, bytes.len)]),
        .reset_token = .{ .bytes = token },
    };
}

test "any frames are read as they were written, in the bytes they said they take" {
    try shakedown.check(std.testing.allocator, {}, bothWays, .{ .cases = 3000 });
}

fn bothWays(_: void, case: *shakedown.Case) !void {
    var buffer: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    var written: [8]Frame = undefined;
    const count = gen.intRange(case.source, usize, 1, written.len);
    for (written[0..count], 1..) |*one, place| {
        one.* = try anyFrame(case, place == count);
        const before = w.end;
        try one.write(&w);
        try expect.equal(w.end - before, one.encodedLen());
    }
    var frames: frame.Frames = .init(w.buffered(), open);
    var at: usize = 0;
    while (at < count) {
        const found = (try frames.next()) orelse return error.TooFewFrames;
        // PADDING frames one after another are read as one row.
        var padding: usize = 0;
        while (at < count and written[at] == .padding) : (at += 1) padding += written[at].padding;
        if (padding > 0) {
            try expect.equalDeep(Frame{ .padding = padding }, found);
            continue;
        }
        try expect.equalDeep(written[at], found);
        try expect.equal(written[at].kind(), frames.type);
        at += 1;
    }
    try std.testing.expect(try frames.next() == null);
}

test "the most data for a room fills it, and a byte more does not fit" {
    try shakedown.check(std.testing.allocator, {}, mostData, .{ .cases = 3000 });
}

fn mostData(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    const zeros: [17_000]u8 = @splat(0);
    const room = if (gen.boolean(s)) gen.intRange(s, usize, 0, 100) else gen.intRange(s, usize, 16_300, 16_500);
    const id: stream.StreamId = .fromInt(gen.int(s, u62));
    const offset = gen.intRange(s, u62, 0, last - @as(u62, zeros.len));
    const extent = gen.enumValue(s, frame.Extent);
    const crypto = gen.boolean(s);
    const most = if (crypto) frame.Crypto.mostData(offset, room) else frame.Stream.mostData(id, offset, extent, room);
    // Without room for the fields, not even a frame of no data fits.
    const least = if (most) |len| len + 1 else 0;
    for ([_]?usize{ most, least }, [_]bool{ true, false }) |maybe, fits| {
        const len = maybe orelse continue;
        const value: Frame = if (crypto)
            .{ .crypto = .{ .offset = offset, .data = zeros[0..len] } }
        else
            .{ .stream = .{ .stream = id, .offset = offset, .data = zeros[0..len], .extent = extent } };
        try expect.equal(fits, value.encodedLen() <= room);
    }
}

test "any bytes are frames that lie one after another, or are refused, and an accepted one is written again" {
    try shakedown.check(std.testing.allocator, {}, anyBytes, .{ .cases = 6000 });
}

fn anyBytes(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    var buffer: [512]u8 = undefined;
    const bytes = gen.mutated(s, &buffer, &examples);
    const rules: frame.Rules = .{
        .in = gen.enumValue(s, packet.Type),
        .receiver = gen.enumValue(s, stream.Role),
        .max_datagram_frame_size = gen.int(s, u62),
        .takes_reset_stream_at = gen.boolean(s),
    };
    var frames: frame.Frames = .init(bytes, rules);
    var end: usize = 0;
    while (true) {
        const found = (frames.next() catch |err| {
            _ = frame.codeOf(err);
            return expect.equal(bytes.len - end, frames.cursor.rest.len);
        }) orelse break;
        try std.testing.expect(frames.len > 0);
        end += frames.len;
        try expect.equal(bytes.len - end, frames.cursor.rest.len);
        // Written again it says the same, in as many bytes or fewer.
        var again: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&again);
        try found.write(&w);
        try std.testing.expect(w.end <= frames.len);
        var reread: frame.Frames = .init(w.buffered(), rules);
        try expect.equalDeep(@as(?Frame, found), try reread.next());
    }
    try expect.equal(bytes.len, end);
}
