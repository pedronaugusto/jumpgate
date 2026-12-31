//! A server that was started again, and all its players who come back at once: what each costs it by what the player and
//! the server kept.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const cloak = @import("cloak");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Endpoint = @import("Endpoint.zig");
const Tokens = @import("Tokens.zig");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const SessionCache = cloak.tls.SessionCache;
const TicketKeys = cloak.tls.TicketKeys;

const gpa = std.testing.allocator;

/// How many there are, how many come at the same moment, and from how many addresses. The simulated network holds 1024
/// datagrams, and a hello may take two.
const players = 500;
const wave = 250;
const homes = 40;
/// How many handshakes the server has go on at a time.
const tasks = 64;

/// What one player's program keeps from one connection to the next.
const Player = struct {
    sessions: SessionCache,
    tokens: Tokens,

    fn init() !Player {
        var sessions: SessionCache = try .init(gpa, .{ .max_entries = .fromRaw(4) });
        errdefer sessions.deinit();
        return .{ .sessions = sessions, .tokens = try .init(gpa, .{ .max_entries = 2 }) };
    }

    fn deinit(player: *Player) void {
        player.sessions.deinit();
        player.tokens.deinit(gpa);
    }
};

/// What all who came found, and what the server had to do for them.
const Costs = struct {
    came: usize = 0,
    /// Handshakes with the server's certificate and its signature, and those that went on with a session.
    signed: usize = 0,
    resumed: usize = 0,
    /// Datagrams the server answered by asking for proof of the address, which is a round trip more.
    asked: u64 = 0,
    /// The longest any of them waited to be in.
    longest: f64 = 0,
};

/// Everybody's machine.
const Everyone = struct {
    io: Io,
    world: *World,
    endpoints: [homes]Endpoint,
    list: []Player,

    fn visit(everyone: *Everyone, number: usize, to: *const IpAddress, costs: *Costs) Io.Cancelable!void {
        everyone.tryVisit(number, to, costs) catch |err| {
            if (err == error.Canceled) return error.Canceled;
            std.log.debug("player {d} is not in: {t}", .{ number, err });
        };
    }

    fn tryVisit(everyone: *Everyone, number: usize, to: *const IpAddress, costs: *Costs) !void {
        const io = everyone.io;
        const player = &everyone.list[number];
        var options = everyone.world.connecting();
        options.tls.resumption = .{ .cache = &player.sessions };
        options.tokens = &player.tokens;
        const from = Endpoint.now(io);
        const connection = try everyone.endpoints[number % homes].connect(io, to, options);
        defer connection.deinit(io);
        costs.longest = @max(costs.longest, from.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64));
        const info = connection.info(io);
        // The answer comes after what the server gives for the next time.
        try connection.confirmed(io);
        try World.fetch(io, connection, 100);
        costs.came += 1;
        costs.resumed += @intFromBool(info.resumed);
        costs.signed += @intFromBool(info.peer_scheme != null);
    }

    /// Starts the server at `at` with the secrets it kept, and has everybody come.
    fn comeTo(everyone: *Everyone, at: *const IpAddress, ticket_key: u8, secret: u8) !Costs {
        const world = everyone.world;
        const server_io = world.server.io();
        var keys: TicketKeys = try .init(gpa, .{});
        defer keys.deinit();
        try keys.rotate(&@as([32]u8, @splat(ticket_key)), Io.Clock.real.now(server_io));
        world.setup.tickets = &keys;
        defer world.setup.tickets = null;
        const server = try Endpoint.bind(gpa, server_io, at, .{ .is_serving = true, .secret = &@splat(secret) });
        defer server.deinit(server_io);
        var serving: Io.Group = .init;
        defer serving.cancel(server_io);
        for (0..tasks) |_| try serving.concurrent(server_io, World.serveOne, .{ world, server_io, server });

        var costs: Costs = .{};
        const io = everyone.io;
        var coming: Io.Group = .init;
        defer coming.cancel(io);
        var number: usize = 0;
        while (number < everyone.list.len) {
            for (0..@min(wave, everyone.list.len - number)) |_| {
                try coming.concurrent(io, visit, .{ everyone, number, at, &costs });
                number += 1;
            }
            try coming.await(io);
        }
        const census = server.census(server_io);
        costs.asked = census.strangers.retried;
        // Everybody got in at the first try: nobody was dropped, or put out for another.
        try expect.equal(@as(usize, players), costs.came);
        try expect.equal(@as(u64, 0), census.strangers.crowded + census.strangers.outwaited + census.displaced);
        try std.testing.expect(costs.longest < 5);
        return costs;
    }
};

test "all players who come back after a restart cost no signature with their tickets, and no round trip more with their tokens" {
    var world: World = undefined;
    try world.init(.{});
    defer world.deinit();
    try world.play(struct {
        fn body(_: Io, w: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            var addresses: [homes]IpAddress = undefined;
            for (&addresses, 1..) |*address, number| {
                address.* = .{ .ip4 = .{ .bytes = .{ 10, 9, 1, @intCast(number) }, .port = 0 } }; // safe: 40 at most
            }
            const io = (try w.sim.node("everyone", .{ .addresses = &addresses })).io();
            const list = try gpa.alloc(Player, players);
            defer gpa.free(list);
            var born: usize = 0;
            defer for (list[0..born]) |*player| player.deinit();
            for (list) |*player| {
                player.* = try .init();
                born += 1;
            }
            var everyone: Everyone = .{ .io = io, .world = w, .endpoints = undefined, .list = list };
            var made: usize = 0;
            defer for (everyone.endpoints[0..made]) |endpoint| endpoint.deinit(io);
            for (&everyone.endpoints, &addresses) |*endpoint, *address| {
                endpoint.* = try .bind(gpa, io, address, .{ .receive_batch = 1, .send_batch = 1 });
                made += 1;
            }
            var at = w.server_address;
            at.setPort(5000);

            // The first time nobody has anything: a signature for each, and most are asked for proof.
            const first = try everyone.comeTo(&at, 1, 1);
            try expect.equal(@as(usize, players), first.signed);
            try std.testing.expect(first.asked >= players / 4);

            // The server kept both of its secrets: each player costs it one handshake without a signature, and no Retry.
            const both = try everyone.comeTo(&at, 1, 1);
            try expect.equal(@as(usize, 0), both.signed);
            try expect.equal(@as(usize, players), both.resumed);
            try expect.equal(@as(u64, 0), both.asked);

            // It kept the ticket key alone: no signature, and most are asked.
            const by_ticket = try everyone.comeTo(&at, 1, 2);
            try expect.equal(@as(usize, 0), by_ticket.signed);
            try std.testing.expect(by_ticket.asked >= players / 4);

            // The other secret alone: a signature for each, and nobody is asked.
            const by_token = try everyone.comeTo(&at, 2, 2);
            try expect.equal(@as(usize, players), by_token.signed);
            try expect.equal(@as(usize, 0), by_token.resumed);
            try expect.equal(@as(u64, 0), by_token.asked);
        }
    }.body);
}
