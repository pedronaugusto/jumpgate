//! A client that was here before: its session, from one connection to the next.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const cloak = @import("cloak");
const time = @import("time.zig");
const Pair = @import("../testing/Pair.zig");
const SessionCache = cloak.tls.SessionCache;
const TicketKeys = cloak.tls.TicketKeys;

const gpa = std.testing.allocator;

const hour = 60 * 60;

/// The calendar's time so many seconds after the tests' own.
fn at(seconds: i64) std.Io.Timestamp {
    return Pair.wall.toTimestamp().addDuration(.fromSeconds(seconds));
}

/// Gives a server a new ticket key, of bytes that are all `material`.
fn turn(keys: *TicketKeys, material: u8, seconds: i64) !void {
    return keys.rotate(&@as([32]u8, @splat(material)), at(seconds));
}

/// Connects so many seconds after the tests begin, with what both sides have kept, and says whether the session was an
/// earlier one's. What holds in either case is checked here.
fn visit(cache: *SessionCache, keys: *TicketKeys, seconds: i64, how: Pair.Setup) !bool {
    var setup = how;
    setup.cache = cache;
    setup.tickets = keys;
    setup.client.wall = at(seconds);
    setup.server.wall = at(seconds);
    var pair: Pair = undefined;
    try pair.init(setup);
    defer pair.deinit();
    try pair.handshake();
    // The server's tickets, however often they are lost.
    try pair.pass(.literal("3s"));
    const of_client = pair.client.info().?;
    const of_server = pair.server.info().?;
    try expect.equal(of_client.resumed, of_server.resumed);
    // Who the server is is known either way.
    try std.testing.expect(of_client.peer_authenticated);
    try expect.equal(@as(?u16, 0), of_client.pin);
    // It signs a full handshake alone.
    try expect.equal(!of_client.resumed, of_server.credential != null);
    try expect.equal(!of_client.resumed, of_client.peer_scheme != null);
    return of_client.resumed;
}

test "a client that comes back goes on with its session, and the server signs nothing" {
    var cache: SessionCache = try .init(gpa, .{});
    defer cache.deinit();
    var keys: TicketKeys = try .init(gpa, .{});
    defer keys.deinit();
    try turn(&keys, 1, 0);
    try expect.equal(false, try visit(&cache, &keys, 0, .{}));
    try expect.equal(@as(usize, 2), cache.count());
    for (1..4) |times| try expect.equal(true, try visit(&cache, &keys, @intCast(times * hour), .{})); // safe: 3 at most
    // One is used for each connection and none twice, and each connection brings two.
    try expect.equal(@as(usize, 4), cache.count());
}

test "a session outlasts the client's program" {
    var cache: SessionCache = try .init(gpa, .{});
    defer cache.deinit();
    var keys: TicketKeys = try .init(gpa, .{});
    defer keys.deinit();
    try turn(&keys, 1, 0);
    try expect.equal(false, try visit(&cache, &keys, 0, .{}));
    var saved = try cache.save(gpa, at(60));
    defer saved.deinit(gpa);
    var later: SessionCache = try .init(gpa, .{});
    defer later.deinit();
    try later.load(saved.expose(), at(hour), .{});
    try expect.equal(true, try visit(&later, &keys, hour, .{}));
}

test "a session outlasts the server's program and a turn of its ticket keys" {
    var cache: SessionCache = try .init(gpa, .{});
    defer cache.deinit();
    var keys: TicketKeys = try .init(gpa, .{});
    defer keys.deinit();
    try turn(&keys, 1, 0);
    try expect.equal(false, try visit(&cache, &keys, 0, .{}));
    // The new key makes tickets, and the old one still opens its own.
    try turn(&keys, 2, 5 * hour);
    try expect.equal(true, try visit(&cache, &keys, 5 * hour + 1, .{}));
    // Another run of the server, which has the second key alone.
    var restarted: TicketKeys = try .init(gpa, .{});
    defer restarted.deinit();
    try turn(&restarted, 2, 6 * hour);
    try expect.equal(true, try visit(&cache, &restarted, 6 * hour + 1, .{}));
}

test "a server that does not know the session lets the client in as if it were the first time" {
    var cache: SessionCache = try .init(gpa, .{});
    defer cache.deinit();
    var keys: TicketKeys = try .init(gpa, .{});
    defer keys.deinit();
    try turn(&keys, 1, 0);
    try expect.equal(false, try visit(&cache, &keys, 0, .{}));
    var others: TicketKeys = try .init(gpa, .{});
    defer others.deinit();
    try turn(&others, 2, 0);
    try expect.equal(false, try visit(&cache, &others, hour, .{}));
    // And knows it from there on.
    try expect.equal(true, try visit(&cache, &others, hour + 60, .{}));
    // A session is over a day after its full handshake, whatever keys there are.
    try expect.equal(false, try visit(&cache, &others, 26 * hour, .{}));
}

test "a client that comes back gets in over a network that loses, doubles and turns around packets" {
    for (1..9) |seed| {
        var cache: SessionCache = try .init(gpa, .{});
        defer cache.deinit();
        var keys: TicketKeys = try .init(gpa, .{});
        defer keys.deinit();
        try turn(&keys, 1, 0);
        errdefer std.debug.print("seed {d}\n", .{seed});
        const weather: Pair.Weather = .{ .lost = 15, .doubled = 10, .jitter = .literal("15ms") };
        try expect.equal(false, try visit(&cache, &keys, 0, .{ .seed = seed }));
        try expect.equal(true, try visit(&cache, &keys, 60, .{ .seed = seed, .weather = weather }));
        try expect.equal(true, try visit(&cache, &keys, 120, .{ .seed = seed + 100, .weather = weather }));
    }
}

test "what the server says in a resumed handshake counts, and not what it said before" {
    var cache: SessionCache = try .init(gpa, .{});
    defer cache.deinit();
    var keys: TicketKeys = try .init(gpa, .{});
    defer keys.deinit();
    try turn(&keys, 1, 0);
    const Said = struct { idle: time.Span, window: u32, streams: u32, datagram: u16 };
    const said = [_]Said{
        .{ .idle = .literal("30s"), .window = 1 << 20, .streams = 100, .datagram = 1000 },
        .{ .idle = .literal("5s"), .window = 64 * 1024, .streams = 1, .datagram = 0 },
    };
    for (said, 0..) |now, times| {
        var setup: Pair.Setup = .{ .cache = &cache, .tickets = &keys };
        setup.server.idle = now.idle;
        setup.server.streams.connection_window = now.window;
        setup.server.streams.bidirectional = now.streams;
        setup.server.max_datagram_frame_size = now.datagram;
        var pair: Pair = undefined;
        try pair.init(setup);
        defer pair.deinit();
        try pair.handshake();
        try pair.pass(.literal("1s"));
        try expect.equal(times == 1, pair.client.info().?.resumed);
        const agreed = &pair.client.state.agreed.?;
        try std.testing.expect(agreed.max_idle_timeout.eql(now.idle.convertClamped(.millisecond, u64, .down)));
        try expect.equal(@as(u62, now.window), agreed.initial_max_data);
        try expect.equal(now.datagram > 0, pair.client.maxDatagram() > 0);
        _ = try pair.client.open(.bidirectional);
        if (now.streams == 1) try expect.failure(error.StreamLimitReached, pair.client.open(.bidirectional));
    }
}
