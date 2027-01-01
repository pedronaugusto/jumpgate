const std = @import("std");
const cloak = @import("cloak");
const jumpgate = @import("jumpgate");

pub fn main(init: std.process.Init) !void {
    var datagram: [1200]u8 = @splat(0);
    const header = "\xc0\x1a\x2a\x3a\x4a\x02\x01\x02\x01\x09";
    @memcpy(datagram[0..header.len], header);
    var reply: [64]u8 = undefined;
    const answer = (try answerUnknown(&datagram, &reply)).?;
    std.debug.assert(std.mem.eql(u8, answer[1..], "\x00\x00\x00\x00\x01\x09\x02\x01\x02\x00\x00\x00\x01\x6b\x33\x43\xcf"));
    try payloads();

    var client: Connection = undefined;
    try dial(&client, init.gpa, init.io, .{ .ip4 = .loopback(4433) }, &.{@splat(0)});
    defer client.deinit();
    var network: Nowhere = .{};
    const next = try turn(&client, clock(init.io), &network);
    // The client's hello went out, in as many datagrams as it takes, and goes again if nobody answers.
    std.debug.assert(network.sent > 0);
    std.debug.assert(next != null);

    // A server on a port of the system's choice, that nobody finds.
    const here: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const server = try jumpgate.Endpoint.bind(init.gpa, init.io, &here, .{ .is_serving = true });
    defer server.deinit(init.io);
    var outbox = try server.outbox(init.gpa, 64);
    defer outbox.deinit();
    var match: Match = .{};
    try tick(init.io, &.{}, &outbox, &match);
    _ = &meetPlayers;
    _ = &answerLater;
    try sessionsOf(init.gpa, init.io);
}

/// The sessions of a player who was nowhere yet, written and read, and a server's keys.
fn sessionsOf(gpa: std.mem.Allocator, io: std.Io) !void {
    var sessions: cloak.tls.SessionCache = try .init(gpa, .{});
    defer sessions.deinit();
    var bytes: [256]u8 = undefined;
    var file: std.Io.Writer = .fixed(&bytes);
    try keep(gpa, io, &sessions, &file);
    try recall(io, &sessions, file.buffered());
    std.debug.assert(sessions.count() == 0);
    var tickets: cloak.tls.TicketKeys = try .init(gpa, .{});
    defer tickets.deinit();
    var material: [32]u8 = undefined;
    try io.randomSecure(&material);
    try turnKeys(io, &tickets, &material);
    _ = &comeBack;
    _ = &listMatches;
    _ = &acceptEarly;
    _ = &answerPlayer;
}

/// A match nobody is in.
const Match = struct {
    fn isFull(_: *Match, _: std.Io) bool {
        return true;
    }

    fn enter(_: *Match, _: std.Io, _: jumpgate.Connection) void {}

    fn leave(_: *Match, _: std.Io, _: jumpgate.Connection) void {}

    fn result(_: *Match, _: std.Io) ?[]const u8 {
        return null;
    }

    fn apply(_: *Match, _: jumpgate.Connection, _: []const u8, _: Instant) void {}

    fn stateFor(_: *Match, _: jumpgate.Connection) []const u8 {
        return "";
    }
};

/// A network nobody else is on.
const Nowhere = struct {
    /// Datagrams.
    sent: usize = 0,

    const Came = struct { from: std.Io.net.IpAddress, mark: jumpgate.wire.Mark, bytes: []u8 };

    fn receive(_: *Nowhere) ?Came {
        return null;
    }

    fn send(network: *Nowhere, to: *const std.Io.net.IpAddress, datagram: []const u8) !void {
        std.debug.assert(to.getPort() == 4433);
        // Each that begins a connection is a full one, which shows that the path carries them.
        std.debug.assert(datagram.len == 1200);
        network.sent += 1;
    }
};

// --- README:server ---
const endpoint = jumpgate.endpoint;

/// Meets players for as long as it is let, each in a task of its own: a handshake costs its own task and nobody else.
fn meetPlayers(io: std.Io, server: jumpgate.Endpoint, credentials: []const cloak.tls.Credential, match: *Match) !void {
    var group: std.Io.Group = .init;
    defer group.cancel(io);
    while (true) {
        const incoming = server.accept(io) catch |err| switch (err) {
            // `finish` has begun: whoever is inside stays until it has everything.
            error.EndpointClosed => return group.await(io),
            else => |other| return other,
        };
        if (match.isFull(io)) {
            try incoming.refuse(io, "the match is full");
            continue;
        }
        // Without a task for it a client is forgotten, and comes again.
        group.concurrent(io, join, .{ io, incoming, credentials, match }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => incoming.ignore(io),
        };
    }
}

fn join(io: std.Io, incoming: endpoint.Incoming, credentials: []const cloak.tls.Credential, match: *Match) std.Io.Cancelable!void {
    const player = incoming.accept(io, .{ .tls = .{ .credentials = credentials, .alpn = &.{"game"} } }) catch |err| switch (err) {
        error.Canceled => |canceled| return canceled,
        else => {
            std.log.info("a player did not get in: {t}", .{err});
            return;
        },
    };
    defer player.deinit(io);
    match.enter(io, player);
    defer match.leave(io, player);
    try player.closed(io);
}

/// One tick, on the game's own thread: what the players did goes in, and the state of the world goes to all of them in
/// one go.
fn tick(io: std.Io, players: []const jumpgate.Connection, outbox: *endpoint.Outbox, world: anytype) !void {
    var inputs: [16]jumpgate.Connection.Received = undefined;
    var room: [16 * 1200]u8 = undefined;
    for (players) |player| for (player.takeDatagrams(io, &inputs, &room)) |input| world.apply(player, input.bytes, input.at);
    for (players) |player| {
        player.queueDatagram(io, world.stateFor(player), .{ .urgency = .high, .expires = .literal("50ms") }) catch |err| {
            // One that takes no datagrams, or none so large, cannot play, and the others go on. Its own task takes it out.
            player.close(io, 1, @errorName(err));
            continue;
        };
        try outbox.add(io, player);
    }
    try outbox.flush(io);
}

/// Answers what a player asked on a stream as soon as the match knows it, and not at all where the player gave the question
/// up meanwhile. `match` calls `player.say` when it knows more. Ask what there is to hear of first, then look, then wait for
/// news since: so nothing is missed, and no wait returns for what was seen already.
fn answerLater(io: std.Io, player: jumpgate.Connection, stream: jumpgate.Stream, match: *Match) !void {
    while (true) {
        const word = player.word(io);
        const fate = stream.fate(io);
        if (fate.sending == .stopped or fate.receiving == .reset) return;
        if (match.result(io)) |result| {
            try stream.write(io, result);
            return stream.finish(io);
        }
        _ = try player.wait(io, &.{ .{ .said = word }, stream.changedSince(fate) }, .none);
    }
}
// --- README:server ---

// --- README:resume ---
/// Connects a player who was here before. A server that knows the session shows no certificate and signs nothing; one that
/// does not lets the player in as if it were the first time. `connection.info(io).resumed` says which it was.
fn comeBack(
    io: std.Io,
    player: jumpgate.Endpoint,
    server: *const std.Io.net.IpAddress,
    pins: []const [32]u8,
    sessions: *cloak.tls.SessionCache,
    tokens: *jumpgate.endpoint.Tokens,
) !jumpgate.Connection {
    return player.connect(io, server, .{
        .tls = .{
            .identity = .none,
            .verify = .{ .raw_key = .{ .pins = pins } },
            .alpn = &.{"game"},
            .resumption = .{ .cache = sessions },
        },
        // By these a crowded server believes where the player is, and does not ask for proof first.
        .tokens = tokens,
    });
}

/// Writes the sessions down when the program ends. They hold secrets, as a private key does: `file` is one that only its
/// user may read.
fn keep(gpa: std.mem.Allocator, io: std.Io, sessions: *cloak.tls.SessionCache, file: *std.Io.Writer) !void {
    var saved = try sessions.save(gpa, std.Io.Clock.real.now(io));
    defer saved.deinit(gpa);
    try file.writeAll(saved.expose());
    try file.flush();
}

/// Reads them when it starts, once, as each is for one connection.
fn recall(io: std.Io, sessions: *cloak.tls.SessionCache, saved: []const u8) !void {
    sessions.load(saved, std.Io.Clock.real.now(io), .{}) catch |err| switch (err) {
        error.OutOfMemory => return err,
        error.InvalidSessions, error.StaleSessions, error.UnsupportedVersion => std.log.info("begins without sessions: {t}", .{err}),
    };
}

/// The server's side: with its start and every six hours, before `accept` is given `.tickets = tickets` beside the
/// credentials. `material` is 32 random bytes, others each time. A server that keeps the last over a restart knows everybody.
fn turnKeys(io: std.Io, tickets: *cloak.tls.TicketKeys, material: *const [32]u8) !void {
    try tickets.rotate(material, std.Io.Clock.real.now(io));
}
// --- README:resume ---

// --- README:early ---
/// Asks for the list of matches with the first packets, where the player was here before. That may come to the server twice,
/// from somebody who saw it, so it is a question and changes nothing: whoever would join a match waits for the handshake.
fn listMatches(io: std.Io, connection: jumpgate.Connection, into: []u8) !usize {
    // A server that took none of what came early has done nothing with it: the question goes again.
    return question(io, connection, .{ .early = true }, into) catch |err| switch (err) {
        error.EarlyRejected => question(io, connection, .{}, into),
        else => |other| other,
    };
}

fn question(io: std.Io, connection: jumpgate.Connection, opening: jumpgate.endpoint.Opening, into: []u8) !usize {
    const stream = try connection.open(io, opening);
    defer stream.deinit(io);
    try stream.write(io, "matches");
    try stream.finish(io);
    return stream.read(io, into);
}

/// The server's side. `guard` is one for all players and stands as long as the server does: it lets a player's first words
/// in once. One made with the server takes none for its first ten seconds, as a copy may be from before. They are taken only
/// where the player's address is proven, as by its `tokens`: one that comes from another network waits for the handshake.
fn acceptEarly(
    io: std.Io,
    incoming: jumpgate.endpoint.Incoming,
    credentials: []const cloak.tls.Credential,
    tickets: *cloak.tls.TicketKeys,
    guard: *cloak.tls.quic.ReplayGuard,
) !jumpgate.Connection {
    return incoming.accept(io, .{
        .tls = .{ .credentials = credentials, .alpn = &.{"game"}, .tickets = tickets },
        .early = .{ .guard = guard },
    });
}

/// Answers one stream. What came early may be a copy: anything but a question waits for the proof that its player is there.
fn answerPlayer(io: std.Io, player: jumpgate.Connection, stream: jumpgate.Stream, request: []const u8) !void {
    if (stream.early and !std.mem.eql(u8, request, "matches")) try player.confirmed(io);
    try stream.write(io, "none is open now");
    try stream.finish(io);
}
// --- README:early ---

// --- README:client ---
const Connection = jumpgate.connection.Connection;
const Instant = jumpgate.connection.Instant;

/// Begins a connection to the server whose public key has one of these pins, and gives it something to say.
fn dial(client: *Connection, gpa: std.mem.Allocator, io: std.Io, server: std.Io.net.IpAddress, pins: []const [32]u8) !void {
    var random: [32 + 16]u8 = undefined;
    try io.randomSecure(&random);
    try client.init(gpa, clock(io), .{ .client = .{
        .tls = .{ .identity = .none, .verify = .{ .raw_key = .{ .pins = pins } }, .alpn = &.{"echo"} },
        .settings = .{ .seed = random[0..32].*, .wall = std.Io.Clock.real.now(io), .keep_alive = .literal("10s") },
        .address = server,
        .destination = try .init(random[32..40]),
        .local_id = try .init(random[40..48]),
    } });
}

/// One turn of a program's loop: what came goes in, what is to be sent goes out. Returns when the next is due, if
/// nothing comes before.
fn turn(connection: *Connection, now: Instant, network: anytype) !?Instant {
    while (network.receive()) |came| connection.receive(now, 0, &came.from, came.mark, came.bytes);
    connection.expire(now);
    while (connection.next()) |event| switch (event) {
        .connected => {
            // Bytes that all arrive, in their order, and a message that is worth something for 50 ms alone.
            const stream = try connection.open(.bidirectional);
            _ = try connection.write(stream, "hello");
            try connection.finishStream(stream);
            try connection.sendDatagram(now, "here I am", .{ .urgency = .high, .expires = .literal("50ms") });
        },
        .readable => |stream| {
            var bytes: [1024]u8 = undefined;
            while (true) switch (try connection.read(stream, &bytes)) {
                .data => |len| std.log.info("{s}", .{bytes[0..len]}),
                .empty, .end, .reset => break,
            };
        },
        .closed => |ending| std.log.info("over: {t}", .{ending}),
        else => {},
    };
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    while (connection.send(now, &buffer)) |outgoing| try network.send(&outgoing.to, outgoing.bytes);
    return connection.deadline();
}

fn clock(io: std.Io) Instant {
    return .fromTimestampClamped(std.Io.Clock.awake.now(io), .exact);
}
// --- README:client ---

// --- README:datagram ---
const wire = jumpgate.wire;

/// What a server answers to a datagram of a version it does not know: the versions it does.
/// Null where it answers nothing, or where a connection does.
fn answerUnknown(datagram: []u8, reply: []u8) !?[]const u8 {
    if (datagram.len < wire.packet.min_initial_datagram) return null;
    var packets: wire.packet.Packets = .init(datagram, .literal(8)); // this server's ids have 8 bytes
    while (true) {
        const packet = (packets.next() catch |err| {
            // A packet to drop, never a connection to close: the next call goes on after it.
            std.log.debug("dropped a packet: {t}", .{err});
            continue;
        }) orelse return null;
        const unknown = switch (packet) {
            .unsupported => |long| long,
            else => continue, // .sealed: find its keys by `destination`, take the mask off, open it
        };
        const offer: wire.invariant.Offer = .{
            .destination = unknown.source,
            .source = unknown.destination,
            .versions = &.{ .v1, .v2 },
        };
        var w: std.Io.Writer = .fixed(reply);
        try offer.write(&w);
        return w.buffered();
    }
}
// --- README:datagram ---

// --- README:frames ---
/// Writes a packet's payload, and reads it as its receiver does.
fn payloads() !void {
    var buffer: [1200]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    const hello: jumpgate.wire.Frame = .{ .stream = .{
        .stream = .init(.client, .bidirectional, 0),
        .data = "hello",
        .fin = true,
    } };
    try hello.write(&w);

    var frames: jumpgate.wire.Frames = .init(w.buffered(), .{ .in = .one_rtt, .receiver = .server });
    while (true) {
        const next = frames.next() catch |err| {
            // The connection closes with this code, for a frame of this type.
            std.log.err("{t}, frame type {d}", .{ jumpgate.wire.frame.codeOf(err), @backingInt(frames.type) });
            return err;
        };
        switch (next orelse break) {
            .stream => |stream| {
                std.debug.assert(stream.fin);
                std.debug.assert(std.mem.eql(u8, stream.data, "hello"));
            },
            else => {},
        }
    }
}
// --- README:frames ---
