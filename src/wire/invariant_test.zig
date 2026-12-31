const std = @import("std");
const shakedown = @import("shakedown");
const invariant = @import("invariant.zig");
const Version = @import("version.zig").Version;
const hex = @import("../testing/hex.zig").hex;
const expect = shakedown.expect;
const gen = shakedown.gen;

/// The last three are of versions nobody here knows, one with ids longer than version 1 has.
const examples = [_][]const u8{
    // The headers of RFC 9001 appendix A.2 and A.4.
    hex("c000000001088394c8f03e5157080000449e7b9aec34"),
    hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba"),
    hex("80000000000401020304021112000000011a2a3a4a"),
    hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"),
    hex("91ff00001d0211220133aabbcc"),
    hex("80ff00001d0000"),
    &("\x80\x1a\x2a\x3a\x4a\x19".* ++ long_destination ++ "\x15".* ++ long_source ++ "rest".*),
};
const long_destination: [25]u8 = @splat('d');
const long_source: [21]u8 = @splat('s');

test "a packet of an unknown version still gives its ids" {
    const long = (try invariant.parse(examples[6])).long;
    try expect.equal(true, long.version.isReserved());
    try expect.equalSlices(u8, &long_destination, long.destination);
    try expect.equalSlices(u8, &long_source, long.source);
    try expect.equalSlices(u8, "rest", long.rest);
}

test "a short header gives an id of the length its receiver hands out" {
    const short = (try invariant.parse(examples[3])).short;
    try expect.equal(@as(u8, 0x4c), short.first);
    try expect.equalSlices(u8, "", try short.destination(0));
    try expect.equalSlices(u8, hex("fe4189655e"), try short.destination(5));
    try expect.failure(error.Truncated, short.destination(21));
}

test "a version negotiation packet gives its versions in their order" {
    const long = (try invariant.parse(examples[2])).long;
    try expect.equal(Version.negotiation, long.version);
    var negotiation: invariant.Negotiation = try .parse(long);
    try expect.equalSlices(u8, hex("01020304"), negotiation.destination);
    try expect.equalSlices(u8, hex("1112"), negotiation.source);
    try expect.equal(true, negotiation.versions.contains(.v1));
    try expect.equal(false, negotiation.versions.contains(.negotiation));
    try expect.equalDeep(@as(?Version, .v1), negotiation.versions.next());
    try expect.equal(false, negotiation.versions.contains(.v1));
    try expect.equal(true, negotiation.versions.next().?.isReserved());
    try expect.equalDeep(@as(?Version, null), negotiation.versions.next());
}

test "a version negotiation packet without a whole version in it is refused" {
    const whole = examples[2];
    const ids = whole.len - 8;
    for (ids..whole.len + 1) |end| {
        const parsed = invariant.Negotiation.parse((try invariant.parse(whole[0..end])).long);
        if (end == ids) {
            try expect.failure(error.NoVersions, parsed);
        } else if ((end - ids) % 4 != 0) {
            try expect.failure(error.Truncated, parsed);
        } else {
            try expect.equalSlices(u8, whole[ids..end], (try parsed).versions.bytes);
        }
    }
}

test "an answer needs a version, and ids of 255 bytes at most" {
    var buffer: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    const long_id: [256]u8 = @splat(0);
    try expect.failure(error.NoVersions, (invariant.Offer{ .destination = "", .source = "", .versions = &.{} }).write(&w));
    try expect.failure(error.ConnectionIdTooLong, (invariant.Offer{ .destination = &long_id, .source = "", .versions = &.{.v1} }).write(&w));
    try expect.failure(error.ConnectionIdTooLong, (invariant.Offer{ .destination = "", .source = &long_id, .versions = &.{.v1} }).write(&w));
    try expect.equal(@as(usize, 0), w.end);
}

test "a version negotiation packet is read as it was written" {
    try shakedown.check(std.testing.allocator, {}, offered, .{ .cases = 1000 });
}

fn offered(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    var ids: [2][invariant.max_id_len]u8 = undefined;
    var versions: [8]Version = undefined;
    const count = gen.intRange(s, usize, 1, versions.len);
    for (versions[0..count]) |*version| version.* = @fromBackingInt(gen.int(s, u32));
    const offer: invariant.Offer = .{
        .destination = gen.bytesInto(s, &ids[0]),
        .source = gen.bytesInto(s, &ids[1]),
        .versions = versions[0..count],
        .unused = gen.int(s, u6),
    };
    var buffer: [1 + 4 + 2 * (1 + invariant.max_id_len) + 4 * versions.len]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try offer.write(&w);
    const long = (try invariant.parse(w.buffered())).long;
    try std.testing.expect((long.first & 0x40) != 0);
    var negotiation: invariant.Negotiation = try .parse(long);
    try expect.equalSlices(u8, offer.destination, negotiation.destination);
    try expect.equalSlices(u8, offer.source, negotiation.source);
    for (versions[0..count]) |version| try expect.equalDeep(@as(?Version, version), negotiation.versions.next());
    try expect.equalDeep(@as(?Version, null), negotiation.versions.next());
}

test "each prefix of a header is refused until its ids are whole" {
    for (examples) |example| {
        const whole = try invariant.parse(example);
        const needed = example.len - switch (whole) {
            inline else => |header| header.rest.len,
        };
        for (0..example.len) |cut| {
            const parsed = invariant.parse(example[0..cut]);
            if (cut < needed) try expect.failure(error.Truncated, parsed) else _ = try parsed;
        }
    }
}

test "any bytes are a header whose parts are the bytes, or end inside one" {
    try shakedown.check(std.testing.allocator, {}, anyBytes, .{ .cases = 4000 });
}

fn anyBytes(_: void, case: *shakedown.Case) !void {
    var buffer: [600]u8 = undefined;
    const bytes = gen.mutated(case.source, &buffer, &examples);
    const parsed = invariant.parse(bytes) catch |err| return expect.equal(error.Truncated, err);
    switch (parsed) {
        .short => |short| {
            try expect.equal(bytes[0], short.first);
            try expect.equalSlices(u8, bytes[1..], short.rest);
        },
        .long => |long| {
            try expect.equal(bytes.len, 1 + 4 + 1 + long.destination.len + 1 + long.source.len + long.rest.len);
            try std.testing.expect(std.mem.endsWith(u8, bytes, long.rest));
            const negotiation = invariant.Negotiation.parse(long) catch return;
            var versions = negotiation.versions;
            var count: usize = 0;
            while (versions.next()) |_| count += 1;
            try expect.equal(long.rest.len, 4 * count);
        },
    }
}
