const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const Keys = @import("Keys.zig");
const Spent = @import("Spent.zig");
const token = @import("token.zig");
const ConnectionId = wire.ConnectionId;
const IpAddress = std.Io.net.IpAddress;

const now: token.Date = .fromRaw(1_800_000_000);
const lifetimes: token.Lifetimes = .{ .retry = .literal("15s"), .address = .literal("1h") };

/// One server's keys, and what it draws from.
const Bench = struct {
    keys: Keys,
    prng: std.Random.DefaultPrng = .init(7),

    fn init(bench: *Bench, secret: u8) void {
        bench.* = .{ .keys = undefined };
        bench.keys.init(&@as([Keys.secret_len]u8, @splat(secret)));
    }
};

fn at(seconds: i64) token.Date {
    return now.saturatingAdd(.fromRaw(seconds));
}

fn v1(address: *const IpAddress) token.Bearer {
    return .{ .address = address, .version = .v1 };
}

fn ip(text: []const u8, port: u16) !IpAddress {
    return IpAddress.parse(text, port);
}

test "a Retry's token is good for the address, the port and the id it was given with, for a short while" {
    var bench: Bench = undefined;
    bench.init(1);
    defer bench.keys.deinit();
    const client = try ip("192.0.2.1", 4433);
    const original: ConnectionId = try .init("first id");
    const source: ConnectionId = try .init("the retry's id");
    var bytes: [token.len]u8 = undefined;
    token.sealRetry(&bytes, &bench.keys, bench.prng.random(), now, v1(&client), &source, &original);

    const opened = token.open(&bytes, &bench.keys, at(15), lifetimes, v1(&client), &source);
    try std.testing.expect(opened == .retry);
    try expect.equalSlices(u8, "first id", opened.retry.slice());

    try expect.equal(.refused, token.open(&bytes, &bench.keys, at(16), lifetimes, v1(&client), &source));
    // The clock was set back.
    try expect.equal(.refused, token.open(&bytes, &bench.keys, at(-1), lifetimes, v1(&client), &source));
    try expect.equal(.refused, token.open(&bytes, &bench.keys, now, lifetimes, v1(&try ip("192.0.2.2", 4433)), &source));
    try expect.equal(.refused, token.open(&bytes, &bench.keys, now, lifetimes, v1(&try ip("192.0.2.1", 4434)), &source));
    try expect.equal(.refused, token.open(&bytes, &bench.keys, now, lifetimes, v1(&client), &original));
}

test "a token for later is good for the address from any port, and an old one is as none" {
    var bench: Bench = undefined;
    bench.init(1);
    defer bench.keys.deinit();
    const client = try ip("2001:db8::1", 1000);
    var bytes: [token.len]u8 = undefined;
    token.sealAddress(&bytes, &bench.keys, bench.prng.random(), now, v1(&client));
    const opened = token.open(&bytes, &bench.keys, at(3600), lifetimes, v1(&try ip("2001:db8::1", 2000)), &.empty);
    try std.testing.expect(opened == .address);
    // Each has a mark of its own, however alike they are.
    var other: [token.len]u8 = undefined;
    token.sealAddress(&other, &bench.keys, bench.prng.random(), now, v1(&client));
    const another = token.open(&other, &bench.keys, now, lifetimes, v1(&client), &.empty);
    try std.testing.expect(!std.mem.eql(u8, &opened.address, &another.address));
    try expect.equal(.unknown, token.open(&bytes, &bench.keys, at(3601), lifetimes, v1(&client), &.empty));
    try expect.equal(.unknown, token.open(&bytes, &bench.keys, now, lifetimes, v1(&try ip("2001:db8::2", 1000)), &.empty));
}

test "a token is good for its own version of QUIC alone" {
    var bench: Bench = undefined;
    bench.init(1);
    defer bench.keys.deinit();
    const client = try ip("192.0.2.1", 4433);
    const source: ConnectionId = try .init("source");
    for (std.enums.values(wire.SpokenVersion)) |version| {
        var of_retry: [token.len]u8 = undefined;
        token.sealRetry(&of_retry, &bench.keys, bench.prng.random(), now, .{ .address = &client, .version = version }, &source, &source);
        var of_address: [token.len]u8 = undefined;
        token.sealAddress(&of_address, &bench.keys, bench.prng.random(), now, .{ .address = &client, .version = version });
        for (std.enums.values(wire.SpokenVersion)) |brought_in| {
            const bearer: token.Bearer = .{ .address = &client, .version = brought_in };
            const is_good = brought_in == version;
            const retried = token.open(&of_retry, &bench.keys, now, lifetimes, bearer, &source);
            try expect.equal(@as(std.meta.Tag(token.Opened), if (is_good) .retry else .refused), std.meta.activeTag(retried));
            const returned = token.open(&of_address, &bench.keys, now, lifetimes, bearer, &source);
            try expect.equal(@as(std.meta.Tag(token.Opened), if (is_good) .address else .unknown), std.meta.activeTag(returned));
        }
    }
}

test "a token is believed once while it is good, whatever number of others comes, up to those there is room for" {
    const gpa = std.testing.allocator;
    const lifetime = lifetimes.address;
    var prng: std.Random.DefaultPrng = .init(3);
    var spent: Spent = .init(1000, now);
    defer spent.deinit(gpa);
    var marks: [1900]token.Mark = undefined;
    for (&marks) |*mark| prng.random().bytes(mark);
    // The first in one filter, the rest in the other.
    for (marks[0..1000]) |*mark| try spent.add(gpa, mark, now, lifetime);
    for (marks[1000..]) |*mark| try spent.add(gpa, mark, at(3599), lifetime);
    for (&marks) |*mark| try std.testing.expect(spent.has(mark));
    // What was never here is mostly known as such.
    var mistaken: usize = 0;
    for (0..10_000) |_| {
        var mark: token.Mark = undefined;
        prng.random().bytes(&mark);
        mistaken += @intFromBool(spent.has(&mark));
    }
    try std.testing.expect(mistaken < 100);
    // An hour and more after the first the filter with those is emptied. They are too old to be believed by then.
    var late: token.Mark = undefined;
    prng.random().bytes(&late);
    try spent.add(gpa, &late, at(3600 + 3600), lifetime);
    try std.testing.expect(spent.has(&late) and spent.has(&marks[1000]));

    // Room for none: none is believed.
    var closed: Spent = .init(0, now);
    defer closed.deinit(gpa);
    try std.testing.expect(closed.has(&late));
}

test "a token changed anywhere, cut, or another server's is not believed" {
    var bench: Bench = undefined;
    bench.init(1);
    defer bench.keys.deinit();
    var other: Bench = undefined;
    other.init(2);
    defer other.keys.deinit();
    const client = try ip("192.0.2.1", 4433);
    const source: ConnectionId = try .init("source");
    var bytes: [token.len]u8 = undefined;
    token.sealRetry(&bytes, &bench.keys, bench.prng.random(), now, v1(&client), &source, &source);
    try expect.equal(.refused, token.open(&bytes, &other.keys, now, lifetimes, v1(&client), &source));
    for (0..bytes.len) |i| {
        try expect.equal(.unknown, token.open(bytes[0..i], &bench.keys, now, lifetimes, v1(&client), &source));
        bytes[i] ^= 1;
        const opened = token.open(&bytes, &bench.keys, now, lifetimes, v1(&client), &source);
        // 1 with its lowest bit changed is 0, which is no kind.
        try std.testing.expect(if (i == 0) opened == .unknown else opened == .refused);
        bytes[i] ^= 1;
    }
    try std.testing.expect(token.open(&bytes, &bench.keys, now, lifetimes, v1(&client), &source) == .retry);
}

test "one id has one reset token for one secret" {
    var bench: Bench = undefined;
    bench.init(1);
    defer bench.keys.deinit();
    var again: Bench = undefined;
    again.init(1);
    defer again.keys.deinit();
    var other: Bench = undefined;
    other.init(2);
    defer other.keys.deinit();
    const id: ConnectionId = try .init("12345678");
    const made = bench.keys.resetToken(&id);
    try std.testing.expect(made.matches(&again.keys.resetToken(&id).bytes));
    try std.testing.expect(!made.matches(&other.keys.resetToken(&id).bytes));
    try std.testing.expect(!made.matches(&bench.keys.resetToken(&try .init("12345679")).bytes));
}
