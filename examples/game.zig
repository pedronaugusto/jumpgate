//! A small game server and three who play on it, in one program, over the machine's own network. Whoever stands where the
//! coin lies has it, and the next one lies somewhere else.
//!
//! Where everybody is goes to all as a datagram each tick: it is worth something until the next one, so one that is lost is
//! not sent again. Who has how many coins goes by a stream, as every word of that has to arrive. In the middle of the match
//! green changes its network, and blue leaves and comes back, once more from another machine while the first is there still.
//!
//! `playAll` is what happens, `Match` is the server's side of it, and `Player` a player's.
const std = @import("std");
const cloak = @import("cloak");
const jumpgate = @import("jumpgate");

const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Endpoint = jumpgate.Endpoint;
const Connection = jumpgate.Connection;
const Stream = jumpgate.Stream;

/// The story takes three seconds. Where somebody in it waits for what never comes, it is ended.
pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const Outcome = union(enum) { told: anyerror!void, late: Io.Cancelable!void };
    var room: [2]Outcome = undefined;
    var first: Io.Select(Outcome) = .init(io, &room);
    defer first.cancelDiscard();
    try first.concurrent(.told, story, .{ init.gpa, io });
    try first.concurrent(.late, Io.sleep, .{ io, .fromSeconds(30), .awake });
    switch (try first.await()) {
        .told => |result| try result,
        .late => return error.StoryTookTooLong,
    }
}

/// Sets the server up, and runs its two halves beside the players. Whichever of the three fails ends the story: a server
/// whose tick has stopped would hold its players in a match that stands still.
fn story(gpa: std.mem.Allocator, io: Io) anyerror!void {
    var keys: Keys = undefined;
    try keys.init(gpa, io);
    defer keys.deinit();
    // On a port of the system's choice, and with all the system's sockets can do.
    const server: Endpoint = try .bind(gpa, io, &.{ .ip4 = .loopback(0) }, .{ .is_serving = true, .is_full_speed = true });
    defer server.deinit(io);
    var match: Match = .{ .outbox = try server.outbox(gpa, most_players) };
    defer match.outbox.deinit();
    const Part = union(enum) { met: anyerror!void, ticked: anyerror!void, played: anyerror!void };
    var room: [3]Part = undefined;
    var parts: Io.Select(Part) = .init(io, &room);
    defer parts.cancelDiscard();
    try parts.concurrent(.met, meetPlayers, .{ io, server, &keys, &match });
    try parts.concurrent(.ticked, Match.run, .{ &match, io });
    try parts.concurrent(.played, playAll, .{ gpa, io, server, &keys, &match });
    while (true) switch (try parts.await()) {
        // These two end well once the match is over.
        .met, .ticked => |result| try result,
        .played => |result| return result,
    };
}

/// What the players do, and what has to be so.
fn playAll(gpa: std.mem.Allocator, io: Io, server: Endpoint, keys: *const Keys, match: *Match) anyerror!void {
    var red: Player = undefined;
    try red.init(gpa, io, "red", server.localAddress(), keys.pin);
    defer red.deinit(gpa, io);
    var green: Player = undefined;
    try green.init(gpa, io, "green", server.localAddress(), keys.pin);
    defer green.deinit(gpa, io);
    var blue: Player = undefined;
    try blue.init(gpa, io, "blue", server.localAddress(), keys.pin);
    defer blue.deinit(gpa, io);
    for ([_]*Player{ &red, &green, &blue }) |player| try player.come(io);
    try play(io, &.{ &red, &green, &blue }, 45);

    try blue.leave(io);
    const blue_had = blue.scores.of("blue");
    const network = green.visit.?.connection.localAddress(io);
    try green.changeNetwork(io);
    try claim(!green.visit.?.connection.localAddress(io).eql(&network), "green plays on by another network");
    try play(io, &.{ &red, &green }, 15);

    try blue.come(io);
    try claim(blue.visit.?.connection.info(io).resumed, "the server knows blue again");
    try claim(blue.standings.of("blue") >= blue_had, "blue's coins are still there");
    try play(io, &.{ &red, &green, &blue }, 45);

    // Blue's program says nothing any more, and blue begins again at another machine.
    var again: Player = undefined;
    try again.init(gpa, io, "blue", server.localAddress(), keys.pin);
    defer again.deinit(gpa, io);
    try again.come(io);
    try play(io, &.{ &red, &green, &again }, 15);
    const first = blue.visit.?.connection;
    try first.closed(io);
    const ending = first.ending(io).?;
    try claim(ending == .peer and ending.peer == .application and ending.peer.application == second_time, "the first blue was told why it is out");
    try claim(try match.isSeated(io, "blue"), "the second blue has the seat");

    try match.end(io);
    // No tick comes after that, and nobody else writes to it.
    try claim(match.moves > 0, "the server followed green");
    for ([_]*Player{ &red, &green, &again }) |player| {
        try player.visit.?.hearing.await(io);
        try claim(std.meta.eql(player.scores, match.scores), "every word of the score arrived");
    }
    // Everybody is told, and has what was sent before.
    try claim(try server.finish(io, 0, "the match is over", .literal("5s")), "all have left");
}

/// Has the players' programs run for so many frames.
fn play(io: Io, players: []const *Player, frames: usize) !void {
    var next: Io.Clock.Timestamp = .now(io, .awake);
    for (0..frames) |_| {
        for (players) |player| try player.frame(io);
        next = next.addDuration(tick);
        try next.wait(io);
    }
}

fn claim(is_so: bool, words: []const u8) !void {
    if (!is_so) {
        std.log.err("it is not so that {s}", .{words});
        return error.NotSo;
    }
    std.log.info("{s}", .{words});
}

// What both sides know.

const protocol = "coins";
const most_players = 8;
/// Sixty in a second.
const tick: Io.Clock.Duration = .{ .raw = .fromMicroseconds(16_667), .clock = .awake };
/// Who is not heard of for five seconds has left. A player's endpoint says each second that it is there, by itself, so that
/// holds while a level loads. It holds while the program hangs, too: who does nothing is the server's to look for.
const tuning: jumpgate.endpoint.Tuning = .{ .idle = .literal("5s"), .keep_alive = .literal("1s") };
/// How long somebody who came may take to join the match, and somebody in it, in ticks, to say where it wants to go.
const joins_within: Io.Duration = .fromSeconds(5);
const plays_within = 20 * 60;
/// The code a connection is closed with where its player came by another.
const second_time = 4;

/// Across and down, from 0 to `field`.
const Place = [2]u8;
const field = 32;

/// What goes as datagrams. Each lane has numbers of its own.
const Lane = enum(u8) {
    /// Where a player wants to go, to the server.
    goal,
    /// Where the coin and all players are, to each player.
    places,
    /// Where a coin was taken: something to look at, and no harm if it is missed.
    sparks,

    fn options(lane: Lane) Connection.DatagramOptions {
        return switch (lane) {
            // Before all that streams carry. On a slow line a newer one takes the place of the last that has not gone yet, so
            // what arrives is of now, and there is no queue of what was.
            .goal, .places => .{ .urgency = .high, .replaces = @backingInt(lane), .expires = .literal("50ms") },
            .sparks => .{ .urgency = .low, .expires = .literal("200ms") },
        };
    }
};

/// One datagram: a byte for the lane, four for its number in it, and two for each place.
const Message = struct {
    lane: Lane,
    number: u32,
    places: []const Place,

    const head = 5;
    const most = head + (1 + most_players) * @sizeOf(Place);

    fn write(message: *const Message, buffer: *[most]u8) []const u8 {
        const places = std.mem.sliceAsBytes(message.places);
        buffer[0] = @backingInt(message.lane);
        std.mem.writeInt(u32, buffer[1..head], message.number, .big);
        @memcpy(buffer[head..][0..places.len], places);
        return buffer[0 .. head + places.len];
    }

    /// Null for what is no message: a peer may send anything.
    fn read(bytes: []const u8) ?Message {
        if (bytes.len < head + @sizeOf(Place) or (bytes.len - head) % @sizeOf(Place) != 0) return null;
        return .{
            .lane = std.enums.fromInt(Lane, bytes[0]) orelse return null,
            .number = std.mem.readInt(u32, bytes[1..head], .big),
            .places = std.mem.bytesAsSlice(Place, bytes[head..]),
        };
    }
};

/// The newest there was of a lane. Datagrams may overtake each other, and one that was overtaken has nothing to say.
const Newest = struct {
    number: u32 = 0,

    /// Whether this one is newer than all before, and so the newest from now on.
    fn advance(newest: *Newest, number: u32) bool {
        if (number <= newest.number) return false;
        newest.number = number;
        return true;
    }
};

/// Gives `who` each message that has come. After a pause there are many, and all but the newest are of no use, so none is
/// left for the next tick to be late by. No player sends sixty-four in one tick, and whoever does is not waited for.
fn takeAll(io: Io, connection: Connection, who: anytype) void {
    var datagrams: [8]Connection.Received = undefined;
    var buffer: [8 * Message.most]u8 = undefined;
    for (0..8) |_| {
        const came = connection.takeDatagrams(io, &datagrams, &buffer);
        for (came) |datagram| {
            const message = Message.read(datagram.bytes) orelse continue;
            who.take(&message);
        }
        if (came.len < datagrams.len) return;
    }
}

/// Who has how many coins. The server has the true one, and each player what it was told: a line for each change, `red 3`.
const Scores = struct {
    names: [most_players]Name = @splat(@splat(0)),
    coins: [most_players]u32 = @splat(0),

    /// Filled up with zeros.
    const Name = [8]u8;
    /// The longest line, with its end.
    const line_len = @sizeOf(Name) + " 4294967295\n".len;

    /// The row of a player, which is made where there is none.
    fn rowOf(scores: *Scores, name: []const u8) !usize {
        if (name.len == 0 or name.len > @sizeOf(Name)) return error.BadName;
        for (name) |letter| if (!std.ascii.isAlphanumeric(letter)) return error.BadName;
        var whole: Name = @splat(0);
        @memcpy(whole[0..name.len], name);
        for (&scores.names, 0..) |*taken, row| {
            if (taken[0] == 0) taken.* = whole;
            if (std.mem.eql(u8, taken, &whole)) return row;
        }
        return error.MatchFull;
    }

    fn of(scores: Scores, name: []const u8) u32 {
        var copy = scores;
        return if (copy.rowOf(name)) |row| copy.coins[row] else |_| 0;
    }

    fn print(scores: *const Scores, row: usize, buffer: *[line_len]u8) ![]const u8 {
        return std.mem.print(buffer, "{s} {d}\n", .{ std.mem.sliceTo(&scores.names[row], 0), scores.coins[row] });
    }

    fn read(scores: *Scores, line: []const u8) !void {
        const name, const coins = std.mem.cutScalar(u8, line, ' ') orelse return error.BadLine;
        scores.coins[try scores.rowOf(name)] = try std.fmt.parseInt(u32, coins, 10);
    }
};

// The server.

/// By what the server is known, and by what it knows those who come back.
const Keys = struct {
    private: cloak.PrivateKey,
    credentials: [1]cloak.tls.Credential,
    /// The SHA-256 of the public key. Players have it from whoever sent them here, and trust the server that has the key:
    /// there is no certificate to buy, and none that runs out.
    pin: [32]u8,
    tickets: cloak.tls.TicketKeys,
    /// Lets the first words of each who comes back in once: somebody else may have seen them, and send them again.
    guard: cloak.tls.quic.ReplayGuard,

    fn init(keys: *Keys, gpa: std.mem.Allocator, io: Io) !void {
        // A real one is made once and kept in a file.
        keys.private = try .generate(gpa, io, .ed25519);
        errdefer keys.private.deinit();
        keys.pin = keys.private.pin();
        var buffer: [cloak.PrivateKey.max_public_key_info]u8 = undefined;
        const public = keys.private.publicKeyInfo(&buffer);
        keys.credentials = .{.{ .identity = try .initRawKey(gpa, public, keys.private, .{}) }};
        errdefer keys.credentials[0].identity.deinit();
        var random: [64]u8 = undefined;
        try io.randomSecure(&random);
        const now = Io.Clock.real.now(io);
        keys.tickets = try .init(gpa, .{});
        errdefer keys.tickets.deinit();
        // Once is enough for one match. A server that is there for days does it every six hours.
        try keys.tickets.rotate(random[0..32], now);
        // What was sent more than half a second ago comes too late to be taken early, and a guard takes nothing for as long
        // after it was made.
        keys.guard = try .init(gpa, .{ .window = .fromMilliseconds(500) }, random[32..64], now);
    }

    fn deinit(keys: *Keys) void {
        keys.guard.deinit();
        keys.tickets.deinit();
        keys.credentials[0].identity.deinit();
        keys.private.deinit();
        keys.* = undefined;
    }
};

/// Takes whoever comes, each in a task of its own, so that a slow handshake holds nobody else up.
fn meetPlayers(io: Io, server: Endpoint, keys: *Keys, match: *Match) anyerror!void {
    var group: Io.Group = .init;
    defer group.cancel(io);
    while (true) {
        const incoming = server.accept(io) catch |err| switch (err) {
            // `finish` has begun: whoever is inside stays until it has everything.
            error.EndpointClosed => return group.await(io),
            else => |other| return other,
        };
        group.concurrent(io, meet, .{ io, incoming, keys, match }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => incoming.ignore(io), // it comes again
        };
    }
}

/// One connection, from its handshake to its end.
fn meet(io: Io, incoming: jumpgate.endpoint.Incoming, keys: *Keys, match: *Match) Io.Cancelable!void {
    const connection = incoming.accept(io, .{
        .tls = .{ .credentials = &keys.credentials, .alpn = &.{protocol}, .tickets = &keys.tickets },
        .tuning = tuning,
        .early = .{ .guard = &keys.guard },
    }) catch |err| switch (err) {
        error.Canceled => |canceled| return canceled,
        else => {
            std.log.info("somebody did not get in: {t}", .{err});
            return;
        },
    };
    defer connection.deinit(io);
    attend(io, connection, match) catch |err| switch (err) {
        error.Canceled => |canceled| return canceled,
        // The player hears why, unless it is the one that left.
        else => connection.close(io, 1, @errorName(err)),
    };
}

/// Answers a player's questions, and then has it in the match for as long as it stays.
fn attend(io: Io, connection: Connection, match: *Match) !void {
    // Its endpoint would hold the connection for ever, whether its program goes on or not.
    var waiting = try io.concurrent(sendAway, .{ io, connection });
    defer waiting.cancel(io) catch |err| std.log.debug("it was not sent away: {t}", .{err});
    while (true) {
        const stream = try connection.accept(io, .bidirectional);
        defer stream.deinit(io);
        var buffer: [32]u8 = undefined;
        var words = stream.reader(io, &buffer);
        const line = try words.interface.takeDelimiter('\n') orelse continue;
        if (std.mem.eql(u8, line, "standings")) {
            // This may have come early, and may be a copy of what a player asked before: to answer it twice does no harm.
            try match.answer(io, stream);
            continue;
        }
        const name = std.mem.cutPrefix(u8, line, "join ") orelse return error.UnknownWord;
        // To join does something, so it waits for the proof that the player is there, and no copy of it.
        try connection.confirmed(io);
        defer match.leave(io, connection);
        try match.enter(io, connection, stream, name);
        waiting.cancel(io) catch |err| std.log.debug("{s} is in: {t}", .{ name, err });
        return connection.closed(io);
    }
}

/// Ends a connection whose player has not joined in time.
fn sendAway(io: Io, connection: Connection) Io.Cancelable!void {
    try io.sleep(joins_within, .awake);
    connection.close(io, 5, "you did not join");
}

/// A player in the match. Its row in `Match.scores` stays when it leaves.
const Seat = struct {
    connection: Connection,
    news: Stream,
    place: Place,
    goal: Place,
    newest: Newest = .{},
    /// For how many ticks it has not said where it wants to go.
    silence: u32 = 0,
    /// How often it had changed its network when it was looked at last.
    moves: u32 = 0,

    /// Takes what the player sent since the last tick.
    fn hear(seat: *Seat, io: Io) void {
        seat.silence += 1;
        takeAll(io, seat.connection, seat);
        if (seat.silence == plays_within) seat.connection.close(io, 6, "you do not play");
    }

    /// Where it wants to go, and nothing else is believed.
    fn take(seat: *Seat, message: *const Message) void {
        if (message.lane != .goal or !seat.newest.advance(message.number)) return;
        seat.goal = message.places[0];
        seat.silence = 0;
    }

    /// Goes one step on.
    fn step(seat: *Seat) void {
        for (&seat.place, seat.goal) |*at, to| at.* = switch (std.math.order(at.*, @min(to, field))) {
            .lt => at.* + 1,
            .eq => at.*,
            .gt => at.* - 1,
        };
    }

    /// Tells it a line that has to arrive. The tick does not wait for a player: one that has not taken so much of what it
    /// was told before that there is no room for a line is not there any more.
    fn tell(seat: *const Seat, io: Io, line: []const u8) void {
        const taken = seat.news.tryWrite(io, line) catch 0;
        if (taken < line.len) seat.connection.close(io, 3, "you do not listen");
    }
};

/// The match, which the tick has and those who come and go: each holds `lock` for as long as it looks, and waits for no
/// player meanwhile.
const Match = struct {
    outbox: jumpgate.endpoint.Outbox,
    lock: Io.Mutex = .init,
    /// By their rows in `scores`.
    seats: [most_players]?Seat = @splat(null),
    scores: Scores = .{},
    coin: Place = .{ field / 2, field / 2 },
    /// The tick's, and so that of its datagrams.
    number: u32 = 0,
    /// How often a player went on by another network.
    moves: u32 = 0,
    is_over: bool = false,

    fn run(match: *Match, io: Io) anyerror!void {
        var next: Io.Clock.Timestamp = .now(io, .awake);
        while (try match.advance(io)) {
            next = next.addDuration(tick);
            // One that comes a little late is made up for. After a pause, as of the whole machine, the match goes on from now,
            // and does not run through all it missed at once.
            if (next.untilNow(io).raw.nanoseconds > 4 * tick.raw.nanoseconds) next = .now(io, .awake);
            try next.wait(io);
        }
    }

    /// One tick: what the players sent goes in, and where they are goes to all of them in one go. Returns whether there is
    /// another.
    fn advance(match: *Match, io: Io) !bool {
        try match.lock.lock(io);
        defer match.lock.unlock(io);
        if (match.is_over) return false;
        match.number += 1;
        var places: [1 + most_players]Place = @splat(.{ 0, 0 });
        for (&match.seats, places[1..], 0..) |*taken, *place, row| {
            const seat = if (taken.*) |*here| here else continue;
            seat.hear(io);
            seat.step();
            if (std.mem.eql(u8, &seat.place, &match.coin)) try match.giveCoin(io, row);
            place.* = seat.place;
            const moves = seat.connection.moves(io).count;
            match.moves += moves -% seat.moves;
            seat.moves = moves;
        }
        places[0] = match.coin;
        match.show(io, .places, &places);
        // What was queued has woken nobody, so it leaves here in one go. A line of the news did wake the endpoint's task, which
        // may have sent it, and what was queued by then, before this gets there.
        for (&match.seats) |*taken| if (taken.*) |*seat| try match.outbox.add(io, seat.connection);
        try match.outbox.flush(io);
        return true;
    }

    /// Gives the coin to a player, who begins again where it came in.
    fn giveCoin(match: *Match, io: Io, row: usize) !void {
        match.show(io, .sparks, &.{match.coin});
        match.scores.coins[row] += 1;
        try match.tellAll(io, row);
        match.seats[row].?.place = homeOf(row);
        match.coin = .{ (match.coin[0] + 11) % field, (match.coin[1] + 19) % field };
    }

    /// A datagram to everybody.
    fn show(match: *Match, io: Io, lane: Lane, places: []const Place) void {
        var buffer: [Message.most]u8 = undefined;
        const message: Message = .{ .lane = lane, .number = match.number, .places = places };
        const bytes = message.write(&buffer);
        for (&match.seats) |*taken| if (taken.*) |*seat| {
            // One that takes no datagrams cannot play. The others go on.
            seat.connection.queueDatagram(io, bytes, lane.options()) catch |err| seat.connection.close(io, 2, @errorName(err));
        };
    }

    /// How many coins the player of this row has, to everybody.
    fn tellAll(match: *Match, io: Io, row: usize) !void {
        var buffer: [Scores.line_len]u8 = undefined;
        const line = try match.scores.print(row, &buffer);
        for (&match.seats) |*taken| if (taken.*) |*seat| seat.tell(io, line);
    }

    /// Who has how many coins, to somebody who asks.
    fn answer(match: *Match, io: Io, stream: Stream) !void {
        const scores = blk: {
            try match.lock.lock(io);
            defer match.lock.unlock(io);
            break :blk match.scores;
        };
        for (&scores.names, 0..) |*name, row| {
            if (name[0] == 0) break;
            var buffer: [Scores.line_len]u8 = undefined;
            try stream.write(io, try scores.print(row, &buffer));
        }
        try stream.finish(io);
    }

    /// Gives a player its seat: the one it had, where it was here before. A name is all this game asks for. A real one asks
    /// for what the matchmaker gave the player.
    fn enter(match: *Match, io: Io, connection: Connection, news: Stream, name: []const u8) !void {
        try match.lock.lock(io);
        defer match.lock.unlock(io);
        if (match.is_over) return error.MatchOver;
        const row = try match.scores.rowOf(name);
        // Who comes back after its program stopped is here before the server knows that it had gone.
        if (match.seats[row]) |*old| old.connection.close(io, second_time, "you are here a second time");
        const home = homeOf(row);
        match.seats[row] = .{ .connection = connection, .news = news, .place = home, .goal = home };
        // What it has missed, and to the others that it is here.
        var buffer: [Scores.line_len]u8 = undefined;
        for (0..row) |before| match.seats[row].?.tell(io, try match.scores.print(before, &buffer));
        try match.tellAll(io, row);
        for (row + 1..most_players) |behind| {
            if (match.scores.names[behind][0] == 0) break;
            match.seats[row].?.tell(io, try match.scores.print(behind, &buffer));
        }
    }

    fn leave(match: *Match, io: Io, connection: Connection) void {
        match.lock.lockUncancelable(io);
        defer match.lock.unlock(io);
        for (&match.seats) |*taken| if (taken.*) |*seat| {
            // Its seat may be that of its next connection by now.
            if (seat.connection.eql(connection)) taken.* = null;
        };
    }

    /// Whether a player has a seat.
    fn isSeated(match: *Match, io: Io, name: []const u8) !bool {
        try match.lock.lock(io);
        defer match.lock.unlock(io);
        return match.seats[try match.scores.rowOf(name)] != null;
    }

    /// Ends the match, and with it what the players are told.
    fn end(match: *Match, io: Io) !void {
        try match.lock.lock(io);
        defer match.lock.unlock(io);
        match.is_over = true;
        for (&match.seats) |*taken| if (taken.*) |*seat| {
            seat.news.finish(io) catch |err| std.log.debug("somebody left just now: {t}", .{err});
        };
    }

    fn homeOf(row: usize) Place {
        return .{ @intCast(row * 4), field }; // safe: there are eight rows
    }
};

// A player.

const Player = struct {
    name: []const u8,
    server: IpAddress,
    pins: [1][32]u8,
    endpoint: Endpoint,
    /// What the player has of earlier visits, by which it is known the next time, and believed to be where it says. A real
    /// program writes both to a file only its user may read.
    sessions: cloak.tls.SessionCache,
    tokens: jumpgate.endpoint.Tokens,
    visit: ?Visit = null,
    /// What it was told on its last visit, and what it was answered before that.
    scores: Scores = .{},
    standings: Scores = .{},
    coin: Place = .{ 0, 0 },
    newest: Newest = .{},
    number: u32 = 0,

    const Visit = struct { connection: Connection, news: Stream, hearing: Io.Future(anyerror!void) };

    fn init(player: *Player, gpa: std.mem.Allocator, io: Io, name: []const u8, server: IpAddress, pin: [32]u8) !void {
        // On no address of its own, so that it can leave by whichever network there is.
        const endpoint: Endpoint = try .bind(gpa, io, &.{ .ip4 = .unspecified(0) }, .{ .is_full_speed = true });
        errdefer endpoint.deinit(io);
        var sessions: cloak.tls.SessionCache = try .init(gpa, .{});
        errdefer sessions.deinit();
        const tokens: jumpgate.endpoint.Tokens = try .init(gpa, .{});
        player.* = .{
            .name = name,
            .server = server,
            .pins = .{pin},
            .endpoint = endpoint,
            .sessions = sessions,
            .tokens = tokens,
        };
    }

    fn deinit(player: *Player, gpa: std.mem.Allocator, io: Io) void {
        player.leave(io) catch |err| std.log.debug("{s} left at once: {t}", .{ player.name, err });
        player.tokens.deinit(gpa);
        player.sessions.deinit();
        player.endpoint.deinit(io);
        player.* = undefined;
    }

    /// Comes to the match. The first time that takes a round trip before the first question can go. Who was here before asks
    /// it with the first packet.
    fn come(player: *Player, io: Io) !void {
        const connection = try player.endpoint.connect(io, &player.server, .{
            .tls = .{
                .identity = .none,
                .verify = .{ .raw_key = .{ .pins = &player.pins } },
                .alpn = &.{protocol},
                .resumption = .{ .cache = &player.sessions },
            },
            .tuning = tuning,
            .early = true,
            .tokens = &player.tokens,
        });
        errdefer connection.deinit(io);
        player.standings = ask(io, connection, .{ .early = true }) catch |err| switch (err) {
            // The server took nothing early, and did nothing with it. So it is asked again, after the handshake.
            error.EarlyRejected => try ask(io, connection, .{}),
            else => |other| return other,
        };
        const news = try connection.open(io, .{});
        errdefer news.deinit(io);
        for ([_][]const u8{ "join ", player.name, "\n" }) |part| try news.write(io, part);
        player.scores = .{};
        // The numbers begin anew where the server did.
        player.newest = .{};
        const hearing = try io.concurrent(hear, .{ io, news, &player.scores });
        player.visit = .{ .connection = connection, .news = news, .hearing = hearing };
    }

    /// Asks who has how many coins.
    fn ask(io: Io, connection: Connection, opening: jumpgate.endpoint.Opening) !Scores {
        const stream = try connection.open(io, opening);
        defer stream.deinit(io);
        try stream.write(io, "standings\n");
        try stream.finish(io);
        var buffer: [most_players * Scores.line_len + 1]u8 = undefined;
        var len: usize = 0;
        while (len < buffer.len) {
            const count = try stream.read(io, buffer[len..]);
            if (count == 0) break;
            len += count;
        }
        var scores: Scores = .{};
        var lines = std.mem.tokenizeScalar(u8, buffer[0..len], '\n');
        while (lines.next()) |line| try scores.read(line);
        return scores;
    }

    /// Hears the news until they end, in a task of its own: each line, in its order.
    fn hear(io: Io, news: Stream, scores: *Scores) anyerror!void {
        var buffer: [Scores.line_len]u8 = undefined;
        var lines = news.reader(io, &buffer);
        while (try lines.interface.takeDelimiter('\n')) |line| try scores.read(line);
    }

    /// One frame: takes what came, and says where it wants to go, which is to the coin.
    fn frame(player: *Player, io: Io) !void {
        const connection = player.visit.?.connection;
        takeAll(io, connection, player);
        player.number += 1;
        const goal: Message = .{ .lane = .goal, .number = player.number, .places = &.{player.coin} };
        var room: [Message.most]u8 = undefined;
        try connection.sendDatagram(io, goal.write(&room), Lane.goal.options());
    }

    fn take(player: *Player, message: *const Message) void {
        switch (message.lane) {
            .places => if (player.newest.advance(message.number)) {
                player.coin = message.places[0];
            },
            .sparks => std.log.debug("{s} sees sparks at {any}", .{ player.name, message.places[0] }),
            .goal => {}, // no server says that
        }
    }

    /// Goes over to the network the system has now, as a phone does that leaves the Wi-Fi. The match goes on by the old one
    /// until the new one works, so a real program has a task for this, and plays meanwhile. Without the call the endpoint
    /// finds out by itself, once answers are missing.
    fn changeNetwork(player: *Player, io: Io) !void {
        return player.visit.?.connection.move(io, .system);
    }

    /// Says goodbye, if it is here.
    fn leave(player: *Player, io: Io) !void {
        var visit = player.visit orelse return;
        player.visit = null;
        defer visit.connection.deinit(io);
        defer visit.news.deinit(io);
        defer visit.hearing.cancel(io) catch |err| std.log.debug("{s} hears no more: {t}", .{ player.name, err });
        try visit.connection.finish(io, 0, "goodbye", .literal("1s"));
    }
};
