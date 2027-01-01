//! What servers gave a client's program to be believed by, kept and brought again.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Endpoint = @import("Endpoint.zig");
const Tokens = @import("Tokens.zig");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

const gpa = std.testing.allocator;

fn server(number: u8) IpAddress {
    return .{ .ip4 = .{ .bytes = .{ 192, 0, 2, number }, .port = 4433 } };
}

fn expectNext(tokens: *Tokens, from: *const IpAddress, wanted: ?[]const u8) !void {
    return expectNextIn(tokens, from, .v1, wanted);
}

fn expectNextIn(tokens: *Tokens, from: *const IpAddress, version: wire.SpokenVersion, wanted: ?[]const u8) !void {
    var room: [Tokens.max_len]u8 = undefined;
    const token = tokens.take(std.testing.io, from, version, &room) orelse return expect.equal(@as(?[]const u8, null), wanted);
    try expect.equalSlices(u8, wanted orelse return error.NoneWanted, token);
}

test "the newest token of a server goes first, each once, and four of one server are kept" {
    const io = std.testing.io;
    var tokens: Tokens = try .init(gpa, .{});
    defer tokens.deinit(gpa);
    for ([_][]const u8{ "a", "b", "c", "d", "e", "e" }) |token| tokens.put(io, &server(1), .v1, token);
    tokens.put(io, &server(2), .v1, "another's");
    // Neither is one.
    tokens.put(io, &server(1), .v1, "");
    tokens.put(io, &server(1), .v1, &@as([Tokens.max_len + 1]u8, @splat(1)));
    try expect.equal(@as(usize, 5), tokens.count(io));
    for ([_]?[]const u8{ "e", "d", "c", "b", null }) |wanted| try expectNext(&tokens, &server(1), wanted);
    // Another port is another server.
    var other = server(2);
    other.setPort(4434);
    try expectNext(&tokens, &other, null);
    try expectNext(&tokens, &server(2), "another's");
    try expect.equal(@as(usize, 0), tokens.count(io));
}

test "a token is offered in the version it came in alone, also after it was written down" {
    const io = std.testing.io;
    var tokens: Tokens = try .init(gpa, .{});
    defer tokens.deinit(gpa);
    // The same bytes in another version are another token.
    for ([_]wire.SpokenVersion{ .v1, .v2 }) |version| tokens.put(io, &server(1), version, "word");
    tokens.put(io, &server(1), .v2, "newer");
    try expect.equal(@as(usize, 3), tokens.count(io));
    var buffer: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try tokens.save(io, &w);
    var later: Tokens = try .init(gpa, .{});
    defer later.deinit(gpa);
    try later.load(io, w.buffered());
    for ([_]*Tokens{ &tokens, &later }) |each| {
        for ([_]?[]const u8{ "word", null }) |wanted| try expectNextIn(each, &server(1), .v1, wanted);
        for ([_]?[]const u8{ "newer", "word", null }) |wanted| try expectNextIn(each, &server(1), .v2, wanted);
    }
}

test "past all there is room for the oldest token goes, whosever it is" {
    const io = std.testing.io;
    var tokens: Tokens = try .init(gpa, .{ .max_entries = 3 });
    defer tokens.deinit(gpa);
    for (1..5) |number| tokens.put(io, &server(@intCast(number)), .v1, "word"); // safe: below 5
    try expect.equal(@as(usize, 3), tokens.count(io));
    try expectNext(&tokens, &server(1), null);
    for (2..5) |number| try expectNext(&tokens, &server(@intCast(number)), "word"); // safe: below 5
    // With no room at all nothing is kept.
    var none: Tokens = try .init(gpa, .{ .max_entries = 0 });
    defer none.deinit(gpa);
    none.put(io, &server(1), .v1, "word");
    try expectNext(&none, &server(1), null);
}

test "tokens that were written down come back in their order, and bytes that are something else are refused whole" {
    const io = std.testing.io;
    const far: IpAddress = .{ .ip6 = .{ .bytes = [2]u8{ 0x20, 0x01 } ++ @as([14]u8, @splat(9)), .port = 443 } };
    var tokens: Tokens = try .init(gpa, .{});
    defer tokens.deinit(gpa);
    tokens.put(io, &server(1), .v1, "older");
    tokens.put(io, &far, .v1, "far");
    tokens.put(io, &server(1), .v1, "newer");
    var buffer: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try tokens.save(io, &w);
    // One byte for the form, and for each its address, port, version, length and bytes.
    const saved = w.buffered();
    try expect.equal(@as(usize, 1 + 2 * (1 + 4 + 2 + 4 + 2 + 5) + (1 + 16 + 2 + 4 + 2 + 3)), saved.len);

    var later: Tokens = try .init(gpa, .{});
    defer later.deinit(gpa);
    const long = [_]u8{ 2, 4, 192, 0, 2, 1, 0x11, 0x51, 0, 0, 0, 1, 0xff, 0xff };
    const strange = [_]u8{ 2, 4, 192, 0, 2, 1, 0x11, 0x51, 0, 0, 0, 2, 0, 1, 'a' };
    // What version 0.1 of this library wrote: it says no version of QUIC.
    const old = [_]u8{ 1, 4, 192, 0, 2, 1, 0x11, 0x51, 0, 1, 'a' };
    for ([_][]const u8{ "", saved[0 .. saved.len - 1], "\x03", "\x02\x05", &long, &strange, &old }) |bytes| {
        try expect.failure(error.InvalidTokens, later.load(io, bytes));
        try expect.equal(@as(usize, 0), later.count(io));
    }
    try later.load(io, saved);
    try expectNext(&later, &far, "far");
    for ([_]?[]const u8{ "newer", "older", null }) |wanted| try expectNext(&later, &server(1), wanted);
}

/// Connects with what `tokens` has, uses the connection, and leaves.
fn visit(io: Io, world: *World, endpoint: Endpoint, to: *const IpAddress, tokens: *Tokens) !void {
    var options = world.connecting();
    options.tokens = tokens;
    const connection = try endpoint.connect(io, to, options);
    defer connection.deinit(io);
    try connection.confirmed(io);
    try World.fetch(io, connection, 1000);
}

test "a server that asks everybody for proof takes a client it knows at once, also after a restart, and each token once" {
    var world: World = undefined;
    try world.init(.{});
    defer world.deinit();
    try world.play(struct {
        fn body(io: Io, w: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = w.server.io();
            var at = w.server_address;
            at.setPort(5000);
            var tokens: Tokens = try .init(gpa, .{});
            defer tokens.deinit(gpa);
            var copy: Tokens = try .init(gpa, .{});
            defer copy.deinit(gpa);
            // The third has another secret: what the ones before gave says nothing to it.
            for ([_]u8{ 1, 1, 2 }, [_]u64{ 1, 0, 1 }) |secret, asked| {
                const own = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true, .secret = &@splat(secret), .limits = .{ .unproven = 0 } });
                defer own.deinit(server_io);
                var serving = try server_io.concurrent(World.serve, .{ w, server_io, own });
                defer serving.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
                var buffer: [1024]u8 = undefined;
                var written: Io.Writer = .fixed(&buffer);
                try tokens.save(io, &written);
                try visit(io, w, endpoint, &at, &tokens);
                // A hello may take two datagrams, and each is asked.
                const retried = own.census(server_io).strangers.retried;
                try expect.equal(asked > 0, retried > 0);
                // It has one again, and goes on being known.
                try expect.equal(@as(usize, 1), tokens.count(io));
                try visit(io, w, endpoint, &at, &tokens);
                try expect.equal(retried, own.census(server_io).strangers.retried);
                // Whoever wrote one down that was used gets in as anybody does.
                if (asked > 0) continue;
                try copy.load(io, written.buffered());
                try visit(io, w, endpoint, &at, &copy);
                try std.testing.expect(own.census(server_io).strangers.retried > retried);
            }
        }
    }.body);
}
