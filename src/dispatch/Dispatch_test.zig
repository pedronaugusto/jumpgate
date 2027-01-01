const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const Connection = @import("../connection/Connection.zig");
const Hello = @import("../testing/Hello.zig");
const Pair = @import("../testing/Pair.zig");
const Common = @import("Common.zig");
const Dispatch = @import("Dispatch.zig");
const Table = @import("Table.zig");
const name = @import("name.zig");
const ConnectionId = wire.ConnectionId;
const IpAddress = std.Io.net.IpAddress;
const gpa = std.testing.allocator;

const start: time.Instant = .fromRaw(1_000_000_000);
const here: IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 4433 } };
const secret: [32]u8 = @splat(9);

const wall: std.Io.Timestamp = .fromNanoseconds(1_800_000_000_000_000_000);

/// What the tests set of an endpoint's options.
const Setup = struct {
    number: u8 = 0,
    siblings: u8 = 1,
    common: ?*Common = null,
    is_dealing: bool = false,
    versions: wire.VersionOrder = .default,
    limits: Dispatch.Limits = .{},
};

fn makeOne(dispatch: *Dispatch, setup: *const Setup) void {
    dispatch.init(start, &.{
        .seed = @splat(5),
        .secret = &secret,
        .wall = wall,
        .number = setup.number,
        .siblings = setup.siblings,
        .common = setup.common,
        .is_dealing = setup.is_dealing,
        .is_serving = true,
        .versions = setup.versions,
        .limits = setup.limits,
    });
}

/// The second of three endpoints on its port.
fn make(dispatch: *Dispatch, limits: Dispatch.Limits) void {
    makeOne(dispatch, &.{ .number = 1, .siblings = 3, .limits = limits });
}

/// Whose a datagram is, where the other endpoints of the port know nothing of it.
fn route(dispatch: *Dispatch, datagram: []u8, room: *Dispatch.Room) Dispatch.Route {
    const found = dispatch.route(start, &here, datagram, room);
    if (found != .stray) return found;
    return if (dispatch.answerStray(datagram, room)) |answer| .{ .answer = answer } else .dropped;
}

test "a client is met, admitted, found by both ids, and forgotten" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var hello: Hello = try .init(0xaa);
    const arrival = route(&dispatch, &hello.bytes, &room).new;
    try expect.equalSlices(u8, "client", arrival.source.slice());
    try std.testing.expect(arrival.original.eql(&arrival.destination));
    try std.testing.expect(!arrival.is_proven and arrival.retrySource() == null);

    var entry: Dispatch.Entry = .{};
    try dispatch.admit(gpa, &entry, &arrival);
    try expect.equal(&entry, route(&dispatch, &hello.bytes, &room).known);
    const id = try dispatch.assign(gpa, &entry);
    try expect.equal(@as(?u8, 1), name.endpointOf(&id));
    try expect.equal(@as(u32, 0), dispatch.waiting);
    try expect.equal(@as(u32, 1), dispatch.unproven);
    dispatch.settle(&entry);
    try expect.equal(@as(u32, 0), dispatch.unproven);

    var short: [60]u8 = @splat(0x41);
    @memcpy(short[1..][0..name.len], id.slice());
    try expect.equal(&entry, route(&dispatch, &short, &room).known);
    // A late copy of the first packet is no new client.
    try expect.equal(&entry, route(&dispatch, &hello.bytes, &room).known);
    dispatch.forget(&entry);
    try expect.equal(@as(u32, 0), dispatch.connections);
    try std.testing.expect(route(&dispatch, &short, &room) == .answer);
    try std.testing.expect(route(&dispatch, &hello.bytes, &room) == .new);
}

test "each id of a connection leads to it, whatever endpoint reads it, and its token holds after a restart" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var entry: Dispatch.Entry = .{};
    const first = try dispatch.assign(gpa, &entry);
    var ids: [Table.max_ids]ConnectionId = @splat(first);
    var tokens: [Table.max_ids]wire.ResetToken = undefined;
    for (ids[1..]) |*id| id.* = try dispatch.assignMore(gpa, &entry);
    for (&ids, &tokens) |*id, *token| {
        // A balancer that reads the first byte sends it here.
        try expect.equal(@as(?u8, 1), name.endpointOf(id));
        var short: [60]u8 = @splat(0x41);
        @memcpy(short[1..][0..name.len], id.slice());
        try expect.equal(&entry, route(&dispatch, &short, &room).known);
        token.* = dispatch.resetToken(id);
    }
    // One is given up, and comes to nobody.
    dispatch.withdraw(&entry, &ids[2]);
    var short: [60]u8 = @splat(0x41);
    @memcpy(short[1..][0..name.len], ids[2].slice());
    try std.testing.expect(route(&dispatch, &short, &room) == .answer);
    const next = try dispatch.assignMore(gpa, &entry);
    try std.testing.expect(!next.eql(&ids[2]));
    dispatch.forget(&entry);
    try expect.equal(@as(usize, 0), dispatch.table.ids.count());

    // The server is started again with its secret.
    var again: Dispatch = undefined;
    make(&again, .{});
    defer again.deinit(gpa);
    for (&ids, &tokens) |*id, *token| {
        @memcpy(short[1..][0..name.len], id.slice());
        const answer = route(&again, &short, &room).answer;
        try std.testing.expect(token.matches(answer[answer.len - 16 ..][0..16]));
    }
}

test "an id nobody has is answered with its reset token, in fewer bytes than came" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    const id: ConnectionId = try .init("\x01abcdefg");
    const token = dispatch.resetToken(&id);
    // The bytes that come and those that go: one fewer, 42 at most, and none for what cannot be shortened.
    for ([_][2]usize{ .{ 9, 0 }, .{ 21, 0 }, .{ 22, 21 }, .{ 43, 42 }, .{ 1200, 42 } }) |lens| {
        var short: [1200]u8 = @splat(0x41);
        @memcpy(short[1..][0..name.len], id.slice());
        const found = route(&dispatch, short[0..lens[0]], &room);
        if (lens[1] == 0) {
            try std.testing.expect(found == .dropped);
            continue;
        }
        const answer = found.answer;
        try expect.equal(lens[1], answer.len);
        try expect.equal(@as(u8, 0x40), answer[0] & 0xc0);
        try std.testing.expect(token.matches(answer[answer.len - 16 ..][0..16]));
    }
    // No endpoint 9 is on this port, and endpoint 2 answers for its own.
    var short: [60]u8 = @splat(0x41);
    short[1] = 9;
    try std.testing.expect(route(&dispatch, &short, &room) == .dropped);
    short[1] = 2;
    try expect.equal(@as(u8, 2), route(&dispatch, &short, &room).sibling);
}

test "an endpoint that receives for all gives each new client to one of them, and always to the same" {
    var dispatch: Dispatch = undefined;
    makeOne(&dispatch, &.{ .number = 0, .siblings = 4, .is_dealing = true });
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var counts: [4]usize = @splat(0);
    for (0..200) |seed| {
        var hello: Hello = try .init(@intCast(seed)); // safe: below 200
        const number = switch (route(&dispatch, &hello.bytes, &room)) {
            .new => 0,
            .dealt => |other| other,
            else => return error.OtherRoute,
        };
        counts[number] += 1;
        // The client sends it again, from wherever it is by then.
        const again = dispatch.route(start, &neighbor(1), &hello.bytes, &room);
        if (number == 0) try std.testing.expect(again == .new) else try expect.equal(number, again.dealt);
    }
    // Fifty each, more or less: were it chance, fewer than 25 come to one of them once in 10,000 times.
    for (counts) |count| try std.testing.expect(count >= 25);
    // An id that begins with a number goes there: the client may have it of a Retry.
    var hello: Hello = try .to(&try .init("\x03abcdefg"), "");
    try expect.equal(@as(u8, 3), route(&dispatch, &hello.bytes, &room).sibling);
}

test "an endpoint that meets no clients any more gives those that come to one that does, always to the same" {
    var common: Common = try .init(gpa, 0, wall);
    defer common.deinit(gpa);
    // The first receives for all.
    var each: [4]Dispatch = undefined;
    for (&each, 0..) |*dispatch, number| {
        makeOne(dispatch, &.{ .number = @intCast(number), .siblings = 4, .common = &common, .is_dealing = number == 0 }); // safe: four
    }
    defer for (&each) |*dispatch| dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var before: [200]?u8 = @splat(null);
    for (&before, 0..) |*number, seed| {
        var hello: Hello = try .init(@intCast(seed)); // safe: below 200
        const found = route(&each[0], &hello.bytes, &room);
        if (found == .dealt) number.* = found.dealt;
    }
    // It may be the one that receives, too.
    each[0].stopServing();
    each[2].stopServing();
    var counts: [4]usize = @splat(0);
    for (before, 0..) |number, seed| {
        var hello: Hello = try .init(@intCast(seed)); // safe: below 200
        const dealt = route(&each[0], &hello.bytes, &room).dealt;
        try expect.equal(dealt, route(&each[0], &hello.bytes, &room).dealt);
        counts[dealt] += 1;
        // Where a client was given to one that stays, all it sends goes there still.
        if (number == 1 or number == 3) try expect.equal(number.?, dealt);
        try std.testing.expect(each[dealt].routeDealt(start, &here, &hello.bytes, &room) == .new);
    }
    try expect.equal(@as(usize, 0), counts[0] + counts[2]);
    try std.testing.expect(counts[1] >= 50 and counts[3] >= 50);
    // One whose id names an endpoint goes there first, as that may have its connection, and is met by whom it is given to.
    var hello: Hello = try .to(&try .init("\x02abcdefg"), "");
    try expect.equal(@as(u8, 2), route(&each[1], &hello.bytes, &room).sibling);
    const other = route(&each[2], &hello.bytes, &room).dealt;
    try std.testing.expect(other == 1 or other == 3);
    try std.testing.expect(each[other].routeDealt(start, &here, &hello.bytes, &room) == .new);
    // One that stopped in that moment gives it on, and the last one drops it.
    each[other].stopServing();
    try expect.equal(4 - other, each[other].routeDealt(start, &here, &hello.bytes, &room).dealt);
    each[4 - other].stopServing();
    for (&each) |*dispatch| try std.testing.expect(dispatch.routeDealt(start, &here, &hello.bytes, &room) == .dropped);
}

test "what no connection here has the other endpoints are asked about, no more often than strangers are answered" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .answers = 1 });
    defer dispatch.deinit(gpa);
    var short: [60]u8 = @splat(0x41);
    var room: Dispatch.Room = undefined;
    try std.testing.expect(dispatch.route(start, &here, &short, &room) == .stray);
    // Nobody knows it, and no endpoint of the port made its id.
    try expect.equal(@as(?[]const u8, null), dispatch.answerStray(&short, &room));
    try expect.equal(@as(u64, 1), dispatch.counts.unknown);
    try std.testing.expect(dispatch.route(start, &here, &short, &room) == .dropped);
    try expect.equal(@as(u64, 1), dispatch.counts.unanswered);
    // One that is alone has nobody to ask, and such a datagram takes no answer from those who get one.
    var alone: Dispatch = undefined;
    makeOne(&alone, &.{ .limits = .{ .answers = 1 } });
    defer alone.deinit(gpa);
    for (0..3) |_| try std.testing.expect(alone.route(start, &here, &short, &room) == .dropped);
    short[1] = 0;
    try std.testing.expect(alone.route(start, &here, &short, &room) == .answer);
}

/// Two endpoints of one port.
const Two = struct {
    common: Common,
    each: [2]Dispatch,

    fn init(two: *Two, limits: Dispatch.Limits) !void {
        two.common = try .init(gpa, limits.tokens, wall);
        for (&two.each, 0..) |*dispatch, number| {
            makeOne(dispatch, &.{ .number = @intCast(number), .siblings = 2, .common = &two.common, .limits = limits }); // safe: two
        }
    }

    fn deinit(two: *Two) void {
        for (&two.each) |*dispatch| dispatch.deinit(gpa);
        two.common.deinit(gpa);
    }
};

test "endpoints of one port have as many connections together as the limit says" {
    var two: Two = undefined;
    try two.init(.{ .connections = 2 });
    defer two.deinit();
    var room: Dispatch.Room = undefined;
    var entries: [3]Dispatch.Entry = @splat(.{});
    var hellos: [3]Hello = undefined;
    for (&hellos, 0..) |*hello, i| hello.* = try .init(@intCast(0xa0 + i)); // safe: three
    try two.each[0].admit(gpa, &entries[0], &route(&two.each[0], &hellos[0].bytes, &room).new);
    // Two come in the same moment for the last place, each to another endpoint.
    const one = route(&two.each[0], &hellos[1].bytes, &room).new;
    const other = route(&two.each[1], &hellos[2].bytes, &room).new;
    try two.each[1].admit(gpa, &entries[2], &other);
    try expect.failure(error.Overtaken, two.each[0].admit(gpa, &entries[1], &one));
    try expect.equal(@as(u32, 2), two.common.many());
    for (&two.each) |*dispatch| {
        try std.testing.expect(route(dispatch, &hellos[1].bytes, &room) == .answer);
        try expect.equal(@as(u64, 1), dispatch.counts.refused);
        try expect.equal(@as(u32, 1), dispatch.connections);
    }
    // A place that is given back at one is there for the other's.
    two.each[1].forget(&entries[2]);
    try two.each[0].admit(gpa, &entries[1], &route(&two.each[0], &hellos[1].bytes, &room).new);
    // This end's own count among them, and are never refused.
    _ = try two.each[1].assign(gpa, &entries[2]);
    try expect.equal(@as(u32, 3), two.common.many());
    for (&entries, [_]usize{ 0, 0, 1 }) |*entry, number| two.each[number].forget(entry);
    try expect.equal(@as(u32, 0), two.common.many());
}

test "a token is believed once, whichever endpoint of the port it is brought to" {
    var two: Two = undefined;
    // Whoever has none is asked for one.
    try two.init(.{ .unproven = 0 });
    defer two.deinit();
    var room: Dispatch.Room = undefined;
    var tokens: [2][Dispatch.token_len]u8 = undefined;
    for (&tokens) |*bytes| two.each[0].addressToken(start, &here, .v1, bytes);
    var entries: [2]Dispatch.Entry = @splat(.{});
    var first: Hello = try .to(&try .init(&@as([12]u8, @splat(1))), &tokens[0]);
    const arrival = route(&two.each[1], &first.bytes, &room).new;
    try std.testing.expect(arrival.is_proven);
    try two.each[1].admit(gpa, &entries[0], &arrival);
    try std.testing.expect(route(&two.each[0], &first.bytes, &room) == .answer);
    // Brought to both in the same moment, it is the first one's.
    var second: Hello = try .to(&try .init(&@as([12]u8, @splat(2))), &tokens[1]);
    const one = route(&two.each[0], &second.bytes, &room).new;
    const other = route(&two.each[1], &second.bytes, &room).new;
    try two.each[0].admit(gpa, &entries[1], &one);
    var late: Dispatch.Entry = .{};
    try expect.failure(error.Overtaken, two.each[1].admit(gpa, &late, &other));
    try expect.equal(@as(u32, 2), two.common.many());
    two.each[1].forget(&entries[0]);
    two.each[0].forget(&entries[1]);
}

test "what comes from port 0 is dropped, as nothing can be sent there" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var nowhere = here;
    nowhere.setPort(0);
    var hello: Hello = try .init(0xaa);
    try std.testing.expect(dispatch.route(start, &nowhere, &hello.bytes, &room) == .dropped);
    try std.testing.expect(route(&dispatch, &hello.bytes, &room) == .new);
}

test "a peer's reset is found by its token, the last one it gave" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var entry: Dispatch.Entry = .{};
    _ = try dispatch.assign(gpa, &entry);
    defer dispatch.forget(&entry);
    try dispatch.watch(gpa, &entry, .{ .bytes = @splat(0x55) });
    try dispatch.watch(gpa, &entry, .{ .bytes = @splat(0x66) });
    var datagram: [40]u8 = @splat(0x55);
    try std.testing.expect(route(&dispatch, &datagram, &room) == .dropped);
    @memset(datagram[24..], 0x66);
    try expect.equal(&entry, route(&dispatch, &datagram, &room).known);
    // Its other bytes are random, and these look like an id of endpoint 2.
    datagram[1] = 2;
    try expect.equal(&entry, route(&dispatch, &datagram, &room).known);
    datagram[1] = 0x55;
    try dispatch.watch(gpa, &entry, null);
    try std.testing.expect(route(&dispatch, &datagram, &room) == .dropped);
}

test "what is not QUIC's is the program's" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    // STUN, DTLS, RTP, and nothing at all.
    for ([_]u8{ 0x00, 0x16, 0x80 }) |first| {
        var datagram: [40]u8 = @splat(0x07);
        datagram[0] = first;
        try std.testing.expect(route(&dispatch, &datagram, &room) == .foreign);
    }
    try std.testing.expect(route(&dispatch, &.{}, &room) == .foreign);
}

test "another version is answered with those spoken here, but only to a full datagram" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var datagram: [1200]u8 = @splat(0);
    // Ids of the most bytes any version has: 255.
    datagram[0..6].* = .{ 0xc0, 0x01, 0x02, 0x03, 0x04, 255 };
    @memset(datagram[6..][0..255], 0xdd);
    datagram[261] = 255;
    @memset(datagram[262..][0..255], 0xee);
    try std.testing.expect(route(&dispatch, datagram[0..1199], &room) == .dropped);
    const answer = route(&dispatch, &datagram, &room).answer;
    const long = (try wire.invariant.parse(answer)).long;
    try expect.equal(wire.Version.negotiation, long.version);
    try expect.equalSlices(u8, datagram[262..][0..255], long.destination);
    try expect.equalSlices(u8, datagram[6..][0..255], long.source);
    try expect.equalSlices(u8, "\x00\x00\x00\x01\x6b\x33\x43\xcf", long.rest);
}

test "a version clients are not permitted is answered as an unknown one, and a connection begun here may be in it" {
    var dispatch: Dispatch = undefined;
    makeOne(&dispatch, &.{ .versions = try .init(&.{.v2}) });
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var old: Hello = try .init(0xaa);
    const answer = route(&dispatch, &old.bytes, &room).answer;
    try expect.equalSlices(u8, "\x6b\x33\x43\xcf", (try wire.invariant.parse(answer)).long.rest);
    try expect.equal(@as(u32, 0), dispatch.connections);
    const destination: ConnectionId = try .init("original");
    var new: Hello = try .write(&.{ .initial = .{ .version = .v2, .destination = destination, .source = try .init("client") } });
    try expect.equal(wire.SpokenVersion.v2, route(&dispatch, &new.bytes, &room).new.version);
    // This end asked a server of version 1, and that answers.
    var entry: Dispatch.Entry = .{};
    const id = try dispatch.assign(gpa, &entry);
    defer dispatch.forget(&entry);
    var answered: Hello = try .write(&.{ .initial = .{ .destination = id, .source = destination } });
    try expect.equal(&entry, route(&dispatch, &answered.bytes, &room).known);
}

test "no client begins with a small datagram, a short id, or anything but an Initial packet" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var hello: Hello = try .init(0xaa);
    try std.testing.expect(route(&dispatch, hello.bytes[0..1199], &room) == .dropped);
    var brief: Hello = try .write(&.{ .initial = .{ .destination = try .init("7 bytes"), .source = .empty } });
    try std.testing.expect(route(&dispatch, &brief.bytes, &room) == .dropped);
    var late: Hello = try .write(&.{ .handshake = .{ .destination = try .init("a long enough id"), .source = .empty } });
    try std.testing.expect(route(&dispatch, &late.bytes, &room) == .dropped);
}

test "past each limit a client is dropped, asked to come again, or refused" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .connections = 3, .waiting = 1, .unproven = 2 });
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var entries: [3]Dispatch.Entry = @splat(.{});
    defer for (&entries) |*entry| dispatch.forget(entry);
    var first: Hello = try .init(0xa1);
    var second: Hello = try .init(0xa2);
    var third: Hello = try .init(0xa3);
    try dispatch.admit(gpa, &entries[0], &route(&dispatch, &first.bytes, &room).new);
    // One waits, and that is all there may be.
    try std.testing.expect(route(&dispatch, &second.bytes, &room) == .answer);
    try expect.equal(@as(u64, 1), dispatch.counts.retried);
    _ = try dispatch.assign(gpa, &entries[0]);
    try dispatch.admit(gpa, &entries[1], &route(&dispatch, &second.bytes, &room).new);
    _ = try dispatch.assign(gpa, &entries[1]);

    // Two handshakes go on with addresses nobody has proven.
    const asked = route(&dispatch, &third.bytes, &room).answer;
    try expect.equal(@as(u8, 0xf0), asked[0] & 0xf0);
    try expect.equal(@as(u64, 2), dispatch.counts.retried);
    dispatch.settle(&entries[0]);
    try dispatch.admit(gpa, &entries[2], &route(&dispatch, &third.bytes, &room).new);

    var fourth: Hello = try .init(0xa4);
    try std.testing.expect(route(&dispatch, &fourth.bytes, &room) == .answer);
    try expect.equal(@as(u64, 1), dispatch.counts.refused);
    // Room again once one is gone.
    dispatch.forget(&entries[2]);
    dispatch.settle(&entries[1]);
    try std.testing.expect(route(&dispatch, &fourth.bytes, &room) == .new);
}

test "most of the row is kept for clients that prove their address" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .waiting = 16 });
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var entries: [16]Dispatch.Entry = @splat(.{});
    defer for (&entries) |*entry| dispatch.forget(entry);
    // An eighth of 16 is two: they come in as they are, and each after them with the token of a Retry. Each is somebody
    // else.
    for (&entries, 0..) |*entry, i| {
        var hello: Hello = try .init(@intCast(i)); // safe: below 16
        const from = neighbor(@intCast(i)); // safe: below 16
        const found = dispatch.route(start, &from, &hello.bytes, &room);
        if (i < 2) {
            try dispatch.admit(gpa, entry, &found.new);
            continue;
        }
        var again = try follow(found.answer);
        const arrival = dispatch.route(start, &from, &again.bytes, &room).new;
        try std.testing.expect(arrival.is_proven);
        try dispatch.admit(gpa, entry, &arrival);
    }
    try expect.equal(@as(u32, 16), dispatch.waiting);
    try expect.equal(@as(u32, 2), dispatch.waiting_unproven);
    // Full is full, with a token too.
    var late: Hello = try .init(16);
    var again = try follow(route(&dispatch, &late.bytes, &room).answer);
    try std.testing.expect(route(&dispatch, &again.bytes, &room) == .dropped);
    try expect.equal(@as(u64, 1), dispatch.counts.crowded);
    // Room for one without a token once one of the two is taken.
    _ = try dispatch.assign(gpa, &entries[0]);
    try expect.equal(@as(u32, 1), dispatch.waiting_unproven);
    try std.testing.expect(route(&dispatch, &late.bytes, &room) == .new);
}

fn neighbor(number: u8) IpAddress {
    return .{ .ip4 = .{ .bytes = .{ 198, 51, 100, number }, .port = 4433 } };
}

/// Has a client come from `from` with a token. Returns whether it waits then, or is dropped.
fn bring(dispatch: *Dispatch, entry: *Dispatch.Entry, seed: u8, from: *const IpAddress) !bool {
    var room: Dispatch.Room = undefined;
    var hello: Hello = try .init(seed);
    var again = try follow(dispatch.route(start, from, &hello.bytes, &room).answer);
    const arrival = switch (dispatch.route(start, from, &again.bytes, &room)) {
        .new => |arrival| arrival,
        .dropped => return false,
        else => return error.OtherRoute,
    };
    try dispatch.admit(gpa, entry, &arrival);
    return true;
}

test "one address has a quarter of the row, and what is one address is known for IPv6 too" {
    const net: [2]IpAddress = .{ try .parse("2001:db8::1", 1), try .parse("2001:db8::ffff:2", 1) };
    const other_net: IpAddress = try .parse("2001:db8:0:1::1", 1);
    const mapped: [2]IpAddress = .{ try .parse("::ffff:192.0.2.1", 1), try .parse("::ffff:192.0.2.2", 1) };
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .waiting = 16, .unproven = 0 });
    defer dispatch.deinit(gpa);
    var entries: [14]Dispatch.Entry = @splat(.{});
    defer for (&entries) |*entry| dispatch.forget(entry);
    for (entries[0..4], 0..) |*entry, i| try std.testing.expect(try bring(&dispatch, entry, @intCast(i), &net[i % 2])); // safe: below 4
    try std.testing.expect(!try bring(&dispatch, &entries[4], 4, &net[0]));
    try std.testing.expect(try bring(&dispatch, &entries[4], 4, &other_net));
    for (entries[5..9], 5..) |*entry, i| try std.testing.expect(try bring(&dispatch, entry, @intCast(i), &mapped[0])); // safe: below 9
    try std.testing.expect(!try bring(&dispatch, &entries[9], 9, &mapped[0]));
    try std.testing.expect(try bring(&dispatch, &entries[9], 9, &mapped[1]));
    // One that is taken makes room for another.
    _ = try dispatch.assign(gpa, &entries[0]);
    try std.testing.expect(try bring(&dispatch, &entries[10], 10, &net[1]));
}

test "an address has its share of the handshakes for as long as they go on, and no longer" {
    const net: IpAddress = try .parse("2001:db8::1", 1);
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .unproven = 0 });
    defer dispatch.deinit(gpa);
    var entries: [6]Dispatch.Entry = @splat(.{});
    defer for (&entries) |*entry| dispatch.forget(entry);
    for (&entries, 0..) |*entry, i| try std.testing.expect(try bring(&dispatch, entry, @intCast(i), &net)); // safe: below 6
    // That many wait is nothing against them.
    try std.testing.expect(!dispatch.hasItsShare(&entries[5]));
    for (entries[0..4]) |*entry| _ = try dispatch.assign(gpa, entry);
    try std.testing.expect(dispatch.hasItsShare(&entries[5]));
    _ = try dispatch.assign(gpa, &entries[4]);
    // With forty idle tasks a quarter is eleven.
    dispatch.idle = 40;
    try std.testing.expect(!dispatch.hasItsShare(&entries[5]));
    dispatch.idle = 0;
    dispatch.settle(&entries[0]);
    dispatch.settle(&entries[1]);
    try std.testing.expect(!dispatch.hasItsShare(&entries[5]));
}

test "a /48 of IPv6 has half of the row and twice an address's share of the handshakes, whatever its addresses are" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .waiting = 20, .unproven = 0 });
    defer dispatch.deinit(gpa);
    var entries: [12]Dispatch.Entry = @splat(.{});
    defer for (&entries) |*entry| dispatch.forget(entry);
    const outside: IpAddress = try .parse("2001:db8:1::1", 1);
    for (entries[0..10], 0..) |*entry, i| try std.testing.expect(try bring(&dispatch, entry, @intCast(i), &siteAddress(@intCast(i)))); // safe: below 10
    try std.testing.expect(!try bring(&dispatch, &entries[10], 10, &siteAddress(10)));
    try std.testing.expect(try bring(&dispatch, &entries[10], 10, &outside));
    for (entries[0..7]) |*entry| _ = try dispatch.assign(gpa, entry);
    try std.testing.expect(!dispatch.hasItsShare(&entries[9]));
    _ = try dispatch.assign(gpa, &entries[7]);
    try std.testing.expect(dispatch.hasItsShare(&entries[9]));
    try std.testing.expect(!dispatch.hasItsShare(&entries[10]));
}

/// An address of the /48 of the documentation's network, in a /64 of its own.
fn siteAddress(number: u8) IpAddress {
    var bytes: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([12]u8, @splat(0));
    bytes[7] = number;
    return .{ .ip6 = .{ .bytes = bytes, .port = 1 } };
}

test "while clients with a token wait, one without is asked for it once those without have a quarter of the handshakes" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var entries: [5]Dispatch.Entry = @splat(.{});
    defer for (&entries) |*entry| dispatch.forget(entry);
    // Four of one address, whose next has to show a token, and waits with it.
    for (entries[0..4], 0..) |*entry, i| {
        var hello: Hello = try .init(@intCast(i)); // safe: below 4
        try dispatch.admit(gpa, entry, &route(&dispatch, &hello.bytes, &room).new);
        _ = try dispatch.assign(gpa, entry);
    }
    var hello: Hello = try .init(8);
    const other = neighbor(1);
    try std.testing.expect(dispatch.route(start, &other, &hello.bytes, &room) == .new);
    try std.testing.expect(try bring(&dispatch, &entries[4], 4, &here));
    try std.testing.expect(dispatch.route(start, &other, &hello.bytes, &room) == .answer);
    _ = try dispatch.assign(gpa, &entries[4]);
    try std.testing.expect(dispatch.route(start, &other, &hello.bytes, &room) == .new);
}

test "a client counts among its address's handshakes as soon as a task has it, and no longer than that" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .unproven = 0 });
    defer dispatch.deinit(gpa);
    var entries: [5]Dispatch.Entry = @splat(.{});
    defer for (&entries) |*entry| dispatch.forget(entry);
    for (&entries, 0..) |*entry, i| try std.testing.expect(try bring(&dispatch, entry, @intCast(i), &here)); // safe: below 5
    for (entries[0..4]) |*entry| dispatch.take(entry);
    try expect.equal(@as(u32, 1), dispatch.waiting);
    try std.testing.expect(dispatch.hasItsShare(&entries[4]));
    // The program goes on with one, and turns another away.
    _ = try dispatch.assign(gpa, &entries[0]);
    try std.testing.expect(dispatch.hasItsShare(&entries[4]));
    dispatch.forget(&entries[1]);
    try std.testing.expect(!dispatch.hasItsShare(&entries[4]));
    try expect.equal(@as(u32, 1), dispatch.waiting);
}

test "an address that has its share with tokens has none beside it without" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var entries: [5]Dispatch.Entry = @splat(.{});
    defer for (&entries) |*entry| dispatch.forget(entry);
    var hello: Hello = try .init(9);
    try dispatch.admit(gpa, &entries[4], &route(&dispatch, &hello.bytes, &room).new);
    try std.testing.expect(!entries[4].is_proven);
    // From here on everybody is asked for a token.
    dispatch.limits.unproven = 0;
    for (entries[0..4], 0..) |*entry, i| {
        try std.testing.expect(!dispatch.hasItsShare(&entries[4]));
        try std.testing.expect(try bring(&dispatch, entry, @intCast(i), &here)); // safe: below 4
        try std.testing.expect(entry.is_proven);
        _ = try dispatch.assign(gpa, entry);
    }
    try std.testing.expect(dispatch.hasItsShare(&entries[4]));
}

test "whoever writes another's address on first packets takes nothing of what that one has with a token" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var entries: [5]Dispatch.Entry = @splat(.{});
    defer for (&entries) |*entry| dispatch.forget(entry);
    for (entries[0..4], 0..) |*entry, i| {
        var hello: Hello = try .init(@intCast(i)); // safe: below 4
        try dispatch.admit(gpa, entry, &route(&dispatch, &hello.bytes, &room).new);
        _ = try dispatch.assign(gpa, entry);
    }
    // Four handshakes are what an address has in any case. The next has to show that it is there, and is the first of its
    // own.
    try std.testing.expect(try bring(&dispatch, &entries[4], 4, &here));
    try std.testing.expect(entries[4].is_proven);
    try std.testing.expect(!dispatch.hasItsShare(&entries[4]));
}

test "a token of an earlier connection proves its address once" {
    var dispatch: Dispatch = undefined;
    // Everybody else is asked for a Retry's.
    make(&dispatch, .{ .unproven = 0 });
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var tokens: [2][Dispatch.token_len]u8 = undefined;
    for (&tokens) |*bytes| dispatch.addressToken(start, &here, .v1, bytes);
    var entries: [2]Dispatch.Entry = @splat(.{});
    defer for (&entries) |*entry| dispatch.forget(entry);
    for (&tokens, &entries, 0..) |*bytes, *entry, i| {
        // From any port of the same address.
        var from = here;
        from.setPort(@intCast(5000 + i)); // safe: two
        var hello: Hello = try .to(&(try ConnectionId.init(&@as([12]u8, @splat(@intCast(i))))), bytes); // safe: two
        const arrival = dispatch.route(start, &from, &hello.bytes, &room).new;
        try std.testing.expect(arrival.is_proven and !arrival.is_retried and arrival.retrySource() == null);
        // Nothing is spent while nobody took the client.
        try std.testing.expect(dispatch.route(start, &from, &hello.bytes, &room).new.is_proven);
        try dispatch.admit(gpa, entry, &arrival);
        try std.testing.expect(entry.is_proven);
    }
    // Whoever brings one again is asked as anybody is.
    for (&tokens) |*bytes| {
        var hello: Hello = try .to(&(try ConnectionId.init(&@as([12]u8, @splat(9)))), bytes);
        try std.testing.expect(route(&dispatch, &hello.bytes, &room) == .answer);
    }
    try expect.equal(@as(u64, 2), dispatch.counts.retried);
}

test "a token of a connection of another version proves nothing" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    const destination: ConnectionId = try .init("original");
    for (std.enums.values(wire.SpokenVersion)) |given| {
        var bytes: [Dispatch.token_len]u8 = undefined;
        dispatch.addressToken(start, &here, given, &bytes);
        for (std.enums.values(wire.SpokenVersion)) |brought_in| {
            var hello: Hello = try .write(&.{ .initial = .{ .version = brought_in, .destination = destination, .source = .empty, .token = &bytes } });
            const arrival = route(&dispatch, &hello.bytes, &room).new;
            try expect.equal(given == brought_in, arrival.is_proven);
        }
    }
}

/// What a client sends after a Retry.
fn follow(answer: []const u8) !Hello {
    var bytes: Dispatch.Room = undefined;
    @memcpy(bytes[0..answer.len], answer);
    var packets: wire.packet.Packets = .init(bytes[0..answer.len], .literal(name.len));
    const retry = (try packets.next()).?.retry;
    return Hello.to(&retry.source, retry.token);
}

test "a first packet that is not sealed as one is dropped, and one that is stays as it came" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var hello: Hello = try .init(0xaa);
    const sent = hello.bytes;
    try std.testing.expect(route(&dispatch, &hello.bytes, &room) == .new);
    try expect.equalSlices(u8, &sent, &hello.bytes);
    // Its header is as it has to be, and one byte of what follows is not.
    hello.bytes[hello.bytes.len / 2] ^= 1;
    try std.testing.expect(route(&dispatch, &hello.bytes, &room) == .dropped);
    try expect.equal(@as(u64, 1), dispatch.counts.unreadable);
}

test "early data that comes before its client is told by the id it goes to, and has nothing kept or answered here" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .unproven = 0 });
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    // It may be small: the datagram with the hello is the large one.
    const destination: ConnectionId = try .init("original");
    var bytes: [100]u8 = @splat(0);
    const draft: wire.packet.Draft = try .begin(&bytes, &.{ .zero_rtt = .{ .destination = destination, .source = try .init("client") } }, try wire.packet_number.truncate(.fromInt(0), null));
    _ = try draft.finish(0, bytes.len);
    const first = route(&dispatch, &bytes, &room).ahead;
    try std.testing.expect(first.eql(&destination));
    try expect.equalDeep(Dispatch.Counts{}, dispatch.counts);
    try expect.equal(@as(u32, 0), dispatch.connections);
    // No client's first id is as short as this.
    var other: [100]u8 = @splat(0);
    const short: wire.packet.Draft = try .begin(&other, &.{ .zero_rtt = .{ .destination = try .init("seventh"), .source = try .init("client") } }, try wire.packet_number.truncate(.fromInt(0), null));
    _ = try short.finish(0, other.len);
    try std.testing.expect(route(&dispatch, &other, &room) == .dropped);
}

test "answers stop at so many a second, and begin again" {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .answers = 10 });
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var short: [60]u8 = @splat(0x01);
    short[0] = 0x41;
    var sent: usize = 0;
    for (0..100) |_| {
        if (route(&dispatch, &short, &room) == .answer) sent += 1;
    }
    try expect.equal(@as(usize, 10), sent);
    try expect.equal(@as(u64, 90), dispatch.counts.unanswered);
    // Half a second is worth five.
    sent = 0;
    for (0..100) |_| {
        if (dispatch.route(start.saturatingAdd(.literal("500ms")), &here, &short, &room) == .stray) sent += 1;
    }
    try expect.equal(@as(usize, 5), sent);
}

test "a real client follows the Retry, and its token proves its address" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .unproven = 0 });
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    const answer = dispatch.route(pair.now, &here, pair.client.send(pair.now, &buffer).?.bytes, &room).answer;
    pair.bring(.client, room[0..answer.len]);

    const again = pair.client.send(pair.now, &buffer).?.bytes;
    const arrival = dispatch.route(pair.now, &here, again, &room).new;
    try std.testing.expect(arrival.is_proven);
    try std.testing.expect(arrival.original.eql(&Pair.original));
    try std.testing.expect(arrival.retrySource().?.eql(&arrival.destination));
    try std.testing.expect(dispatch.retry(pair.now, &arrival, &room) == null);

    // From another address the token is worth nothing, and the client hears it.
    const elsewhere: IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 2 }, .port = 4433 } };
    const refused = dispatch.route(pair.now, &elsewhere, again, &room).answer;
    pair.bring(.client, room[0..refused.len]);
    try expect.equal(wire.Code.invalid_token, pair.heard(.client, .closed).?.closed.peer.transport.code);
}

test "a real client hears why it is refused" {
    var pair: Pair = undefined;
    try pair.init(.{});
    defer pair.deinit();
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{});
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    const arrival = dispatch.route(pair.now, &here, pair.client.send(pair.now, &buffer).?.bytes, &room).new;
    const answer = dispatch.refuse(&arrival, .connection_refused, "the match has begun", &room);
    pair.bring(.client, room[0..answer.len]);
    try expect.equal(wire.Code.connection_refused, pair.heard(.client, .closed).?.closed.peer.transport.code);
    try expect.equalSlices(u8, "the match has begun", pair.client.closeReason());
}

test "a real client of version 2 follows the Retry, and hears why it is refused" {
    var client = Pair.settings(1);
    client.versions = try .init(&.{.v2});
    var pair: Pair = undefined;
    try pair.init(.{ .client = client });
    defer pair.deinit();
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .unproven = 0 });
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    const answer = dispatch.route(pair.now, &here, pair.client.send(pair.now, &buffer).?.bytes, &room).answer;
    pair.bring(.client, room[0..answer.len]);
    const again = pair.client.send(pair.now, &buffer).?.bytes;
    const arrival = dispatch.route(pair.now, &here, again, &room).new;
    try std.testing.expect(arrival.is_proven and arrival.version == .v2);
    const no = dispatch.refuse(&arrival, .connection_refused, "the match has begun", &room);
    pair.bring(.client, room[0..no.len]);
    try expect.equal(wire.Code.connection_refused, pair.heard(.client, .closed).?.closed.peer.transport.code);
    try expect.equalSlices(u8, "the match has begun", pair.client.closeReason());
}

test "whatever comes, sorting ends, keeps nothing and answers with less" {
    try shakedown.check(gpa, {}, anyBytes, .{ .cases = 5000 });
}

fn anyBytes(_: void, case: *shakedown.Case) !void {
    var dispatch: Dispatch = undefined;
    make(&dispatch, .{ .unproven = shakedown.gen.intRange(case.source, u32, 0, 1) });
    defer dispatch.deinit(gpa);
    var room: Dispatch.Room = undefined;
    const examples = [_][]const u8{
        "\xc0\x00\x00\x00\x01\x08original\x06client\x00\x40\x20",
        "\xf0\x00\x00\x00\x01\x08original\x06client\x00",
        "\xc0\x01\x02\x03\x04\x01a\x01b",
        "\xd0\x6b\x33\x43\xcf\x08original\x06client\x00\x40\x20",
        "\xd0\x00\x00\x00\x01\x08original\x06client\x40\x20",
        "\x41\x01abcdefg and the rest of a packet",
    };
    // Filled up, or a first packet would never be large enough.
    var datagram: [1300]u8 = @splat(0);
    const len = shakedown.gen.mutated(case.source, datagram[0..100], &examples).len;
    const whole = datagram[0..if (shakedown.gen.boolean(case.source)) datagram.len else len];
    switch (route(&dispatch, whole, &room)) {
        .answer => |answer| try std.testing.expect(answer.len < whole.len),
        .known => return error.NobodyIsKnown,
        .new, .ahead, .sibling, .dealt, .stray, .foreign, .dropped => {},
    }
    try expect.equal(@as(u32, 0), dispatch.connections);
}
