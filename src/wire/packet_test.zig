const std = @import("std");
const shakedown = @import("shakedown");
const packet = @import("packet.zig");
const packet_number = @import("packet/number.zig");
const ConnectionId = @import("ConnectionId.zig");
const Code = @import("code.zig").Code;
const Spoken = @import("version.zig").Spoken;
const hex = @import("../testing/hex.zig").hex;
const expect = shakedown.expect;
const gen = shakedown.gen;

// RFC 9001 appendix A: the headers of its packets, without the payloads, which need keys. `initial_masked` stands
// before 1162 bytes, sealed, whose first 16 are the sample.
const client_id = hex("8394c8f03e515708");
const server_id = hex("f067a5502a4262b5");
const initial_header = hex("c300000001088394c8f03e5157080000449e00000002");
const initial_masked = hex("c000000001088394c8f03e5157080000449e7b9aec34");
const initial_mask = hex("437b9aec36");
const answer_header = hex("c1000000010008f067a5502a4262b50040750001");
const answer_masked = hex("cf000000010008f067a5502a4262b5004075c0d9");
const answer_mask = hex("2ec0d8356a");
const retry = hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
const short_packet = hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
const short_mask = hex("aefefe7d03");

// RFC 9369 appendix A: the same packets in version 2. Before 1162 bytes stand 16 of the sample here too.
const initial_header2 = hex("d36b3343cf088394c8f03e5157080000449e00000002");
const initial_masked2 = hex("d76b3343cf088394c8f03e5157080000449ea0c95e82");
const initial_mask2 = hex("94a0c95e80");
const answer_header2 = hex("d16b3343cf0008f067a5502a4262b50040750001");
const answer_masked2 = hex("dc6b3343cf0008f067a5502a4262b5004075d92f");
const answer_mask2 = hex("4dd92e91ea");
const retry2 = hex("cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6");
const short_packet2 = hex("5558b1c60ae7b6b932bc27d786f4bc2bb20f2162ba");
const short_mask2 = hex("97580e32bf");

/// The least there is of each kind of packet, one after another as far as they may be.
const examples = [_][]const u8{
    retry,
    retry2,
    // 0-RTT of version 2, and its Initial.
    hex("e06b3343cf000014" ++ zeros ++ "d06b3343cf00000014" ++ zeros),
    short_packet,
    three_packets,
    // 0-RTT, then a packet of a version nobody here knows.
    hex("d000000001000014" ++ zeros ++ "c0ff00001d0000112233"),
    hex("80000000000401020304021112000000011a2a3a4a"),
};
/// 20 bytes, the least that follow where a number begins.
const zeros = "0000000000000000000000000000000000000000";
/// Initial with a token, Handshake and 1-RTT, all to the same id.
const three_packets = hex("c0000000010201020211220361626314" ++ zeros ++ "e0000000010201020014" ++ zeros ++ "400102" ++ zeros);

fn id(bytes: []const u8) ConnectionId.Error!ConnectionId {
    return .init(bytes);
}

fn sealedOf(packets: *packet.Packets) !packet.Sealed {
    const found = (try packets.next()) orelse return error.NoPacket;
    return found.sealed;
}

test "the client's Initial packet of RFC 9001 appendix A.2 is unmasked" {
    var datagram: [1200]u8 = @splat(0);
    @memcpy(datagram[0..initial_masked.len], initial_masked);
    var packets: packet.Packets = .init(&datagram, .literal(8));
    const sealed = try sealedOf(&packets);
    try expect.equal(packet.Type.initial, sealed.type);
    try expect.equalSlices(u8, client_id, sealed.destination.slice());
    try expect.equalSlices(u8, "", sealed.source.slice());
    try expect.equalSlices(u8, "", sealed.token);
    try expect.equal(datagram.len, sealed.bytes.len);
    try std.testing.expect(&datagram[initial_masked.len] == &sealed.sample()[0]);
    const unmasked = sealed.unmask(initial_mask);
    try expect.equalSlices(u8, initial_header, unmasked.header);
    try expect.equalDeep(packet_number.Truncated{ .value = 2, .len = .four }, unmasked.number);
    try expect.equal(@as(usize, 1162 + packet.tag_len), unmasked.payload.len);
    try unmasked.checkReserved();
    try std.testing.expect(try packets.next() == null);
}

test "the server's Initial packet of RFC 9001 appendix A.3 is written, masked and read" {
    var buffer: [1200]u8 = undefined;
    const draft: packet.Draft = try .begin(&buffer, &.{ .initial = .{ .destination = .empty, .source = try id(server_id) } }, .{ .value = 1, .len = .two });
    // Its payload has 99 bytes, its length 117.
    const finished = try draft.finish(99, 0);
    try expect.equalSlices(u8, answer_header, finished.header());
    try expect.equal(@as(usize, 99), finished.payload().len);
    try expect.equal(answer_header.len + 99 + packet.tag_len, finished.bytes.len);
    finished.mask(answer_mask);
    try expect.equalSlices(u8, answer_masked, finished.header());
    var packets: packet.Packets = .init(finished.bytes, .literal(0));
    const unmasked = (try sealedOf(&packets)).unmask(answer_mask);
    try expect.equalSlices(u8, answer_header, unmasked.header);
    try expect.equalDeep(packet_number.Truncated{ .value = 1, .len = .two }, unmasked.number);
}

test "the Retry packet of RFC 9001 appendix A.4 is read, and written up to its tag" {
    var datagram = retry.*;
    var packets: packet.Packets = .init(&datagram, .literal(8));
    const found = (try packets.next()).?.retry;
    try expect.equal(@as(usize, 0), found.destination.len());
    try expect.equalSlices(u8, server_id, found.source.slice());
    try expect.equalSlices(u8, "token", found.token);
    try expect.equalSlices(u8, hex("04a265ba2eff4d829058fb3f0f2496ba"), found.tag);
    try std.testing.expect(try packets.next() == null);

    var buffer: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    const header: packet.RetryHeader = .{ .destination = .empty, .source = try id(server_id), .token = "token", .unused = 0xf };
    try header.write(&w);
    try expect.equalSlices(u8, found.covered, w.buffered());
    // What the tag covers begins with the id the client first sent to, as A.4 has it.
    w = .fixed(&buffer);
    const original = try id(client_id);
    try packet.writeRetryPrefix(&w, &original);
    try expect.equalSlices(u8, hex("088394c8f03e515708"), w.buffered());
    try expect.failure(error.EmptyRetryToken, (packet.RetryHeader{ .destination = .empty, .source = .empty, .token = "" }).write(&w));
}

test "the short header packet of RFC 9001 appendix A.5 is unmasked" {
    var datagram = short_packet.*;
    var packets: packet.Packets = .init(&datagram, .literal(0));
    const sealed = try sealedOf(&packets);
    try expect.equal(packet.Type.one_rtt, sealed.type);
    try expect.equalSlices(u8, hex("5e5cd55c41f69080575d7999c25a5bfb"), sealed.sample());
    const unmasked = sealed.unmask(short_mask);
    try expect.equalSlices(u8, hex("4200bff4"), unmasked.header);
    try expect.equalSlices(u8, hex("655e5cd55c41f69080575d7999c25a5bfb"), unmasked.payload);
    try expect.equalDeep(packet_number.Truncated{ .value = 0xbff4, .len = .three }, unmasked.number);
    try expect.equal(@as(u1, 0), unmasked.keyPhase());
    try expect.equal(false, unmasked.spin());
    try expect.equal(packet_number.PacketNumber.fromInt(654_360_564), packet_number.restore(unmasked.number, .fromInt(654_360_563)));
}

test "the packets of RFC 9369 appendix A are read in version 2, and written as they stand there" {
    var datagram: [1200]u8 = @splat(0);
    @memcpy(datagram[0..initial_masked2.len], initial_masked2);
    var packets: packet.Packets = .init(&datagram, .literal(8));
    const initial = try sealedOf(&packets);
    try expect.equal(packet.Type.initial, initial.type);
    try expect.equalDeep(@as(?Spoken, .v2), initial.version);
    try expect.equalSlices(u8, client_id, initial.destination.slice());
    const unmasked = initial.unmask(initial_mask2);
    try expect.equalSlices(u8, initial_header2, unmasked.header);
    try expect.equalDeep(packet_number.Truncated{ .value = 2, .len = .four }, unmasked.number);

    var buffer: [1200]u8 = undefined;
    const draft: packet.Draft = try .begin(&buffer, &.{ .initial = .{ .version = .v2, .destination = .empty, .source = try id(server_id) } }, .{ .value = 1, .len = .two });
    const finished = try draft.finish(99, 0);
    try expect.equalSlices(u8, answer_header2, finished.header());
    finished.mask(answer_mask2);
    try expect.equalSlices(u8, answer_masked2, finished.header());

    var answer = retry2.*;
    packets = .init(&answer, .literal(8));
    const found = (try packets.next()).?.retry;
    try expect.equal(Spoken.v2, found.version);
    try expect.equalSlices(u8, "token", found.token);
    var w: std.Io.Writer = .fixed(&buffer);
    const header: packet.RetryHeader = .{ .version = .v2, .destination = .empty, .source = try id(server_id), .token = "token", .unused = 0xf };
    try header.write(&w);
    try expect.equalSlices(u8, found.covered, w.buffered());

    var short = short_packet2.*;
    packets = .init(&short, .literal(0));
    const sealed = try sealedOf(&packets);
    // A short header does not say its version.
    try expect.equalDeep(@as(?Spoken, null), sealed.version);
    try expect.equalSlices(u8, hex("4200bff4"), sealed.unmask(short_mask2).header);
}

test "the type of a long header is read by the numbers of its version" {
    const Row = struct { u2, packet.Type };
    const first_version = [_]Row{ .{ 0, .initial }, .{ 1, .zero_rtt }, .{ 2, .handshake } };
    // RFC 9369 §3.2.
    const second_version = [_]Row{ .{ 1, .initial }, .{ 2, .zero_rtt }, .{ 3, .handshake } };
    for ([_][]const Row{ &first_version, &second_version }, [_]Spoken{ .v1, .v2 }, [_]u2{ 3, 0 }) |rows, version, retry_bits| {
        for (rows) |row| {
            const bits, const kind = row;
            var datagram: [64]u8 = undefined;
            const bytes = try longOf(&datagram, version, bits, kind == .initial);
            try expect.equal(kind == .zero_rtt, packet.beginsEarly(bytes));
            var packets: packet.Packets = .init(bytes, .literal(0));
            const sealed = try sealedOf(&packets);
            try expect.equal(kind, sealed.type);
            try expect.equalDeep(@as(?Spoken, version), sealed.version);
        }
        var datagram: [64]u8 = undefined;
        const bytes = try longOf(&datagram, version, retry_bits, false);
        try expect.equal(false, packet.beginsEarly(bytes));
        var packets: packet.Packets = .init(bytes, .literal(0));
        try expect.equal(version, (try packets.next()).?.retry.version);
    }
    // Early data is told by its version: no such packet in one nobody here knows, in a short header or in half a one.
    for ([_][]const u8{ hex("d0ff00001d000014" ++ zeros), hex("50000000010000"), hex("d0000000"), "" }) |bytes| {
        try expect.equal(false, packet.beginsEarly(bytes));
    }
}

/// A packet with a long header whose type has `bits`, and nothing but zeros behind its length.
fn longOf(buffer: []u8, version: Spoken, bits: u2, has_token: bool) ![]u8 {
    var w: std.Io.Writer = .fixed(buffer);
    try w.writeByte(0xc0 | (@as(u8, bits) << 4));
    try w.writeInt(u32, @backingInt(version.number()), .big);
    try w.writeAll(if (has_token) hex("00000014") else hex("000014"));
    try w.writeAll(hex(zeros));
    return w.buffered();
}

test "the packets of one datagram are read in their order" {
    var datagram = three_packets.*;
    var packets: packet.Packets = .init(&datagram, .literal(2));
    const initial = try sealedOf(&packets);
    try expect.equal(packet.Type.initial, initial.type);
    try expect.equalSlices(u8, "abc", initial.token);
    try expect.equalSlices(u8, hex("1122"), initial.source.slice());
    try expect.equal(packet.Type.handshake, (try sealedOf(&packets)).type);
    const last = try sealedOf(&packets);
    try expect.equal(packet.Type.one_rtt, last.type);
    try expect.equalSlices(u8, hex("0102"), last.destination.slice());
    try std.testing.expect(try packets.next() == null);
}

test "a packet that is dropped takes the next with it only where its length is unknown" {
    // A Handshake packet with 19 bytes where the sample needs 20, one to another id, and a good one.
    var datagram = hex("e00000000101aa0013" ++ zeros[2..] ++ "e00000000101bb0014" ++ zeros ++ "e00000000101aa0014" ++ zeros).*;
    var packets: packet.Packets = .init(&datagram, .literal(1));
    try expect.failure(error.NoSample, packets.next());
    try expect.failure(error.OtherDestination, packets.next());
    try expect.equal(packet.Type.handshake, (try sealedOf(&packets)).type);
    try std.testing.expect(try packets.next() == null);

    var refused: [128]u8 = undefined;
    const cases = [_]struct { packet.Error, []const u8 }{
        .{ error.NoFixedBit, hex("a00000000101aa0014" ++ zeros) },
        .{ error.NoFixedBit, hex("00aa" ++ zeros) },
        .{ error.Truncated, hex("e00000000101aa0015" ++ zeros) },
        .{ error.Truncated, hex("e00000000101aa00ffffffffffffffff" ++ zeros) },
        .{ error.Truncated, hex("40") },
        .{ error.NoSample, hex("40aa" ++ zeros[2..]) },
        .{ error.ConnectionIdTooLong, hex("e000000001" ++ "15" ++ "00" ++ zeros ++ "0014" ++ zeros) },
        .{ error.EmptyRetryToken, retry[0..15] ++ retry[20..] },
        .{ error.Truncated, retry[0..30] },
        .{ error.NoVersions, hex("80000000000000") },
    };
    for (cases) |case| {
        const err, const bytes = case;
        @memcpy(refused[0..bytes.len], bytes);
        packets = .init(refused[0..bytes.len], .literal(1));
        try expect.failure(err, packets.next());
        try std.testing.expect(try packets.next() == null);
    }
}

test "a reserved bit names its code, and is seen only once the mask is off" {
    for ([_][]const u8{ hex("ec00000001000014" ++ zeros), hex("58" ++ zeros) }) |bytes| {
        var datagram: [28]u8 = undefined;
        @memcpy(datagram[0..bytes.len], bytes);
        var packets: packet.Packets = .init(datagram[0..bytes.len], .literal(0));
        const no_mask: [packet.mask_len]u8 = @splat(0);
        const unmasked = (try sealedOf(&packets)).unmask(&no_mask);
        try expect.failure(error.ReservedBits, unmasked.checkReserved());
    }
    try expect.equal(Code.protocol_violation, packet.codeOf(error.ReservedBits));
}

test "a packet is filled up for its sample, and to the length asked for" {
    const header: packet.Header = .{ .one_rtt = .{ .destination = try id("abcd"), .key_phase = 1, .spin = true } };
    const numbers = [_]packet_number.Truncated{ .{ .value = 9, .len = .one }, .{ .value = 9, .len = .four } };
    for (numbers) |number| {
        var buffer: [1300]u8 = @splat(0xff);
        var draft: packet.Draft = try .begin(&buffer, &header, number);
        draft.room()[0] = 1;
        try expect.failure(error.NoSpaceLeft, draft.finish(1, buffer.len + 1));
        try expect.failure(error.NoSpaceLeft, draft.finish(draft.room().len + 1, 0));
        const least = try draft.finish(1, 0);
        try expect.equal(@as(usize, 1 + 4) + @max(number.len.bytes() + 1, 4) + packet.tag_len, least.bytes.len);
        try expectPadded(least.payload(), "\x01");
        draft = try .begin(&buffer, &header, number);
        draft.room()[0] = 1;
        const full = try draft.finish(1, packet.min_initial_datagram);
        try expect.equal(@as(usize, packet.min_initial_datagram), full.bytes.len);
        try expectPadded(full.payload(), "\x01");
    }
}

/// The payload is PADDING frames, and `frames` at its end.
fn expectPadded(payload: []const u8, frames: []const u8) !void {
    const padding = payload.len - frames.len;
    for (payload[0..padding]) |byte| try expect.equal(@as(u8, 0), byte);
    try expect.equalSlices(u8, frames, payload[padding..]);
}

test "a frame that runs to the packet's end keeps its data where the packet is filled up" {
    // A STREAM frame and a DATAGRAM frame without a length (RFC 9000 §19.8, RFC 9221 §4), each as its packet's last.
    for ([_][]const u8{ hex("0804616263"), hex("30616263") }) |last_frame| {
        for ([_]usize{ 0, 60, packet.min_initial_datagram }) |least| {
            var buffer: [1300]u8 = @splat(0xff);
            const draft: packet.Draft = try .begin(&buffer, &.{ .one_rtt = .{ .destination = .empty } }, .{ .value = 0, .len = .one });
            @memcpy(draft.room()[0..last_frame.len], last_frame);
            const finished = try draft.finish(last_frame.len, least);
            try std.testing.expect(finished.bytes.len >= least);
            try expectPadded(finished.payload(), last_frame);
        }
    }
}

test "a buffer that holds no packet is refused, whatever its length" {
    const header: packet.Header = .{ .initial = .{ .destination = try id(client_id), .source = try id(server_id), .token = "token" } };
    // The header, its length in two bytes, and 20 bytes for a sample to be taken from.
    const least = 1 + 4 + 1 + 8 + 1 + 8 + 1 + 5 + 2 + 20;
    var buffer: [least]u8 = undefined;
    for (0..least) |len| try expect.failure(error.NoSpaceLeft, packet.Draft.begin(buffer[0..len], &header, .{ .value = 0, .len = .one }));
    const finished = try (try packet.Draft.begin(&buffer, &header, .{ .value = 0, .len = .one })).finish(0, 0);
    try expect.equal(@as(usize, least), finished.bytes.len);
}

test "a large buffer has a length of four bytes" {
    var buffer: [20_000]u8 = undefined;
    const draft: packet.Draft = try .begin(&buffer, &.{ .handshake = .{ .destination = .empty, .source = .empty } }, .{ .value = 0, .len = .one });
    @memset(draft.room(), 1);
    const finished = try draft.finish(draft.room().len, 0);
    try expect.equal(buffer.len, finished.bytes.len);
    var packets: packet.Packets = .init(finished.bytes, .literal(0));
    try expect.equal(finished.number_at, (try sealedOf(&packets)).number_at);
}

/// A header, whose ids and token lie in what `case` allocates.
fn headerOf(case: *shakedown.Case, destination: ConnectionId, last: bool) !packet.Header {
    const s = case.source;
    const source = try anyIdOf(case);
    const version = gen.enumValue(s, Spoken);
    return switch (gen.intRange(s, u2, 0, if (last) 3 else 2)) {
        0 => .{ .initial = .{ .version = version, .destination = destination, .source = source, .token = try gen.string(s, case.gpa, .{ .kind = .bytes, .max_len = 80 }) } },
        1 => .{ .handshake = .{ .version = version, .destination = destination, .source = source } },
        2 => .{ .zero_rtt = .{ .version = version, .destination = destination, .source = source } },
        3 => .{ .one_rtt = .{ .destination = destination, .key_phase = gen.int(s, u1), .spin = gen.boolean(s) } },
    };
}

fn anyIdOf(case: *shakedown.Case) !ConnectionId {
    var bytes: [ConnectionId.max_len]u8 = undefined;
    return .init(gen.bytesInto(case.source, &bytes));
}

test "a datagram of any packets is read as it was written, header by header" {
    try shakedown.check(std.testing.allocator, {}, writtenAndRead, .{ .cases = 2000, .reach = &.{ "several", "short" } });
}

const Written = struct { header: packet.Header, number: packet_number.Truncated, payload: []const u8, mask: [packet.mask_len]u8 };

fn writtenAndRead(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    var buffer: [2048]u8 = undefined;
    var written: [4]Written = undefined;
    const destination = try anyIdOf(case);
    const count = gen.intRange(s, usize, 1, written.len);
    var end: usize = 0;
    for (written[0..count], 1..) |*one, place| {
        const len = gen.enumValue(s, packet_number.Len);
        const value = gen.int(s, u32) >> @intCast(32 - 8 * len.bytes()); // safe: a shift of at most 24
        one.header = try headerOf(case, destination, place == count);
        one.number = .{ .value = value, .len = len };
        s.bytes(&one.mask);
        const draft: packet.Draft = try .begin(buffer[end..], &one.header, one.number);
        const payload = gen.bytesInto(s, draft.room()[0..100]);
        const finished = try draft.finish(payload.len, gen.intRange(s, usize, 0, 300));
        one.payload = try case.gpa.dupe(u8, finished.payload());
        @memset(finished.tag(), 0x55);
        finished.mask(&one.mask);
        end += finished.bytes.len;
    }
    if (count > 1) case.reached("several");
    var packets: packet.Packets = .init(buffer[0..end], .clamp(destination.len()));
    for (written[0..count]) |*one| {
        const sealed = try sealedOf(&packets);
        try expect.equal(std.meta.activeTag(one.header), sealed.type);
        try expect.equalSlices(u8, destination.slice(), sealed.destination.slice());
        const unmasked = sealed.unmask(&one.mask);
        try expect.equalDeep(one.number, unmasked.number);
        try unmasked.checkReserved();
        try expect.equalSlices(u8, one.payload, unmasked.payload[0 .. unmasked.payload.len - packet.tag_len]);
        switch (one.header) {
            .initial => |*initial| {
                try expect.equalDeep(@as(?Spoken, initial.version), sealed.version);
                try expect.equalSlices(u8, initial.token, sealed.token);
                try expect.equalSlices(u8, initial.source.slice(), sealed.source.slice());
            },
            .zero_rtt, .handshake => |*ids| {
                try expect.equalDeep(@as(?Spoken, ids.version), sealed.version);
                try expect.equalSlices(u8, ids.source.slice(), sealed.source.slice());
            },
            .one_rtt => |*short| {
                case.reached("short");
                try expect.equal(short.key_phase, unmasked.keyPhase());
                try expect.equal(short.spin, unmasked.spin());
            },
        }
    }
    try std.testing.expect(try packets.next() == null);
}

test "each prefix of a datagram is refused or read, and so are any bytes" {
    var buffer: [256]u8 = undefined;
    for (examples) |example| {
        for (0..example.len + 1) |cut| {
            for ([_]ConnectionId.Len{ .literal(0), .literal(2), .literal(20) }) |id_len| {
                @memcpy(buffer[0..cut], example[0..cut]);
                try walk(buffer[0..cut], id_len);
            }
        }
    }
    try shakedown.check(std.testing.allocator, {}, anyBytes, .{ .cases = 5000 });
}

fn anyBytes(_: void, case: *shakedown.Case) !void {
    var buffer: [512]u8 = undefined;
    const bytes = gen.mutated(case.source, &buffer, &examples);
    try walk(bytes, .clamp(gen.intRange(case.source, u8, 0, ConnectionId.max_len)));
}

/// Every packet lies whole inside the datagram, after the one before it, and the walk ends.
fn walk(datagram: []u8, id_len: ConnectionId.Len) !void {
    var packets: packet.Packets = .init(datagram, id_len);
    var steps: usize = 0;
    while (true) : (steps += 1) {
        try std.testing.expect(steps <= datagram.len);
        const before = packets.rest.len;
        const found = (packets.next() catch {
            try std.testing.expect(packets.rest.len < before);
            continue;
        }) orelse break;
        try std.testing.expect(packets.rest.len < before);
        switch (found) {
            .sealed => |*sealed| {
                try expect.equal(before - packets.rest.len, sealed.bytes.len);
                const unmasked = sealed.unmask(sealed.sample()[0..packet.mask_len]);
                try expect.equal(sealed.bytes.len, unmasked.header.len + unmasked.payload.len);
                try std.testing.expect(unmasked.payload.len >= packet.tag_len);
            },
            .retry => |answer| try expect.equal(before, answer.covered.len + packet.tag_len),
            .negotiation, .unsupported => try expect.equal(@as(usize, 0), packets.rest.len),
        }
    }
}
