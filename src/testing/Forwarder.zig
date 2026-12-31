//! The network of the interop runner as a program on `std.Io`: it stands between one client and one server, delays each
//! datagram, holds the line to a rate, drops what does not fit in the row before it, and loses and damages some. In the
//! simulation it is a node, and repeats exactly; over real sockets it is a process on loopback.
const std = @import("std");
const aegis = @import("aegis");
const time = @import("../connection/time.zig");
const clock = @import("../endpoint/clock.zig");
const inlet = @import("../endpoint/inlet.zig");
const Allocator = std.mem.Allocator;
const Instant = time.Instant;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

/// What the line does. The runner's own numbers, but for what is lost.
pub const Weather = struct {
    delay: time.Span = .literal("15ms"),
    /// Bytes a second, and how many datagrams wait before the line.
    rate: f64 = 10_000_000 / 8,
    row: usize = 25,
    /// How many of a hundred are lost, and how many have a byte changed.
    lost: u8 = 0,
    damaged: u8 = 0,
    /// The largest datagram that gets through. A larger one is gone, and nobody is told.
    widest: usize = std.math.maxInt(usize),
    /// Nothing gets through.
    is_dark: bool = false,
};

const max_datagram = 2048;
/// More than the row and all that is under way at the rates and delays of the tests.
const max_flights = 2048;

/// `rear`: the socket at the rear it goes by, or came to.
const Flight = struct { leaves: Instant, lands: Instant, len: usize, rear: usize, bytes: [max_datagram]u8 };

/// One way through it.
const Lane = struct {
    flights: []Flight,
    first: usize = 0,
    count: usize = 0,
    free_at: Instant = .epoch,
    /// Datagrams that were carried, and that were not.
    carried: u64 = 0,
    dropped: u64 = 0,

    /// How many wait before the line.
    fn waiting(lane: *const Lane, now: Instant) usize {
        var many: usize = 0;
        while (many < lane.count) : (many += 1) {
            if (time.isDue(lane.at(lane.count - 1 - many).leaves, now)) break;
        }
        return many;
    }

    fn at(lane: *const Lane, index: usize) *Flight {
        return &lane.flights[(lane.first + index) % lane.flights.len];
    }
};

const State = struct {
    weather: Weather,
    generator: std.Random.DefaultPrng,
    /// To the server, and back.
    there: Lane,
    back: Lane,
    /// Where the client is, for each of the rear sockets once they are networks, and else in the first place.
    clients: [2]?IpAddress = @splat(null),
    /// Which of the rear sockets the server sees.
    rear: usize = 0,
    /// Whether each socket of the client's is on a network of its own: the server sees another address for it.
    are_networks: bool = false,
    /// Which of those are dead.
    is_dead: [2]bool = @splat(false),

    /// By which rear socket a datagram of the client's goes. A socket nobody has seen takes the place of the older one.
    fn rearOf(state: *State, from: *const IpAddress) usize {
        if (!state.are_networks) {
            state.clients[0] = from.*;
            return state.rear;
        }
        for (&state.clients, 0..) |*known, rear| if (known.*) |*client| if (client.eql(from)) return rear;
        if (state.clients[0] != null) state.rear ^= 1;
        state.clients[state.rear] = from.*;
        return state.rear;
    }
};

const Way = enum { there, back };

gpa: Allocator,
state: aegis.BlockingGuarded(State),
/// Something is under way to the server, and to the client.
there: aegis.Condition = .init(),
back: aegis.Condition = .init(),
/// The socket the client sends to, and those the server sees, one at a time.
front: Io.net.Socket,
rears: [2]Io.net.Socket,
/// Behind the lock too, once it runs.
server: IpAddress,
tasks: Io.Group = .init,

const Forwarder = @This();

/// Starts one at `at`, in place, for the server at `server`.
pub fn start(forwarder: *Forwarder, gpa: Allocator, io: Io, at: *const IpAddress, server: *const IpAddress, weather: Weather, seed: u64) !void {
    const there = try gpa.alloc(Flight, max_flights);
    errdefer gpa.free(there);
    const back = try gpa.alloc(Flight, max_flights);
    errdefer gpa.free(back);
    const front = try at.bind(io, .{ .mode = .dgram });
    errdefer front.close(io);
    var own = at.*;
    own.setPort(0);
    const rear = try own.bind(io, .{ .mode = .dgram });
    errdefer rear.close(io);
    const other = try own.bind(io, .{ .mode = .dgram });
    errdefer other.close(io);
    forwarder.* = .{
        .gpa = gpa,
        .state = .init(.{ .weather = weather, .generator = .init(seed), .there = .{ .flights = there }, .back = .{ .flights = back } }),
        .front = front,
        .rears = .{ rear, other },
        .server = server.*,
    };
    errdefer forwarder.tasks.cancel(io);
    for ([_]Way{ .there, .back }) |way| {
        try forwarder.tasks.concurrent(io, take, .{ forwarder, io, way, 0 });
        try forwarder.tasks.concurrent(io, bring, .{ forwarder, io, way });
    }
    try forwarder.tasks.concurrent(io, take, .{ forwarder, io, .back, 1 });
}

pub fn stop(forwarder: *Forwarder, io: Io) void {
    forwarder.tasks.cancel(io);
    forwarder.front.close(io);
    for (&forwarder.rears) |*rear| rear.close(io);
    const state = forwarder.state.teardown();
    forwarder.gpa.free(state.there.flights);
    forwarder.gpa.free(state.back.flights);
    forwarder.* = undefined;
}

/// Changes what the line does from here on.
pub fn turn(forwarder: *Forwarder, io: Io, weather: Weather) void {
    var guard = forwarder.state.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().weather = weather;
}

/// Brings what lands from here on to another server.
pub fn lead(forwarder: *Forwarder, io: Io, server: *const IpAddress) void {
    var guard = forwarder.state.acquireUncancelable(io);
    defer guard.deinit(io);
    forwarder.server = server.*;
}

/// Gives the client another port, as a router does that forgot it. What comes to the old one is lost.
pub fn renumber(forwarder: *Forwarder, io: Io) void {
    var guard = forwarder.state.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().rear ^= 1;
}

/// From here on each socket of the client's is on a network of its own, as a phone's Wi-Fi and the carrier's are. The first
/// that sends is on number 0, the next on number 1, and so on by turns.
pub fn divide(forwarder: *Forwarder, io: Io) void {
    var guard = forwarder.state.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().are_networks = true;
}

/// Whether nothing gets through one of the networks, either way.
pub fn darken(forwarder: *Forwarder, io: Io, network: u1, is_dead: bool) void {
    var guard = forwarder.state.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().is_dead[network] = is_dead;
}

/// How many datagrams went to the server and back.
pub fn carried(forwarder: *Forwarder, io: Io) struct { u64, u64 } {
    var guard = forwarder.state.acquireUncancelable(io);
    defer guard.deinit(io);
    return .{ guard.value().there.carried, guard.value().back.carried };
}

fn laneOf(state: *State, way: Way) *Lane {
    return if (way == .there) &state.there else &state.back;
}

/// `rear` is the socket that is read, where it is one of those.
fn take(forwarder: *Forwarder, io: Io, way: Way, rear: usize) Io.Cancelable!void {
    const socket = if (way == .there) &forwarder.front else &forwarder.rears[rear];
    var messages: [1]Io.net.IncomingMessage = undefined;
    var buffer: [max_datagram]u8 = undefined;
    while (true) {
        const outcome, const count = try inlet.receive(io, socket, &messages, &.{}, &buffer);
        if (outcome == .broken) return;
        for (messages[0..count]) |*message| forwarder.launch(io, way, rear, message);
    }
}

fn launch(forwarder: *Forwarder, io: Io, way: Way, rear: usize, message: *const Io.net.IncomingMessage) void {
    var guard = forwarder.state.acquireUncancelable(io);
    defer guard.deinit(io);
    const state = guard.value();
    const weather = &state.weather;
    const lane = laneOf(state, way);
    const now = clock.now(io);
    const goes_by = if (way == .there) state.rearOf(&message.from) else rear;
    const random = state.generator.random();
    const is_lost = random.uintLessThan(u8, 100) < weather.lost;
    const is_forgotten = if (state.are_networks) state.is_dead[goes_by] else goes_by != state.rear;
    const is_too_large = message.data.len > weather.widest;
    if (is_lost or is_forgotten or is_too_large or weather.is_dark or message.flags.trunc or lane.count == lane.flights.len or lane.waiting(now) >= weather.row) {
        lane.dropped += 1;
        return;
    }
    const begins = if (lane.free_at.compare(now) == .gt) lane.free_at else now;
    const leaves = begins.saturatingAdd(time.fromSeconds(@as(f64, @floatFromInt(message.data.len)) / weather.rate));
    lane.free_at = leaves;
    const flight = lane.at(lane.count);
    flight.leaves = leaves;
    flight.lands = leaves.saturatingAdd(weather.delay);
    flight.len = message.data.len;
    flight.rear = goes_by;
    @memcpy(flight.bytes[0..message.data.len], message.data);
    if (message.data.len > 0 and random.uintLessThan(u8, 100) < weather.damaged) flight.bytes[random.uintLessThan(usize, message.data.len)] ^= 0x55;
    lane.count += 1;
    if (way == .there) forwarder.there.signal(io) else forwarder.back.signal(io);
}

fn bring(forwarder: *Forwarder, io: Io, way: Way) Io.Cancelable!void {
    var bytes: [max_datagram]u8 = undefined;
    while (true) {
        const to, const len, const rear = try forwarder.next(io, way, &bytes);
        const socket = if (way == .there) &forwarder.rears[rear] else &forwarder.front;
        socket.send(io, &to, bytes[0..len]) catch |err| {
            if (err == error.Canceled) return error.Canceled;
            var guard = forwarder.state.acquireUncancelable(io);
            defer guard.deinit(io);
            laneOf(guard.value(), way).dropped += 1;
        };
    }
}

/// Waits until the oldest datagram lands, and copies it out. Returns where it goes, its length and the rear socket in use.
fn next(forwarder: *Forwarder, io: Io, way: Way, into: *[max_datagram]u8) Io.Cancelable!struct { IpAddress, usize, usize } {
    const landing = if (way == .there) &forwarder.there else &forwarder.back;
    var guard = try forwarder.state.acquire(io);
    defer guard.deinit(io);
    while (true) {
        const state = guard.value();
        const lane = laneOf(state, way);
        const now = clock.now(io);
        const flight = if (lane.count > 0) lane.at(0) else null;
        if (flight) |due| if (time.isDue(due.lands, now)) {
            @memcpy(into[0..due.len], due.bytes[0..due.len]);
            const len = due.len;
            const at: usize, const rear = if (state.are_networks) .{ due.rear, due.rear } else .{ 0, state.rear };
            lane.first = (lane.first + 1) % lane.flights.len;
            lane.count -= 1;
            lane.carried += 1;
            return .{ if (way == .there) forwarder.server else state.clients[at].?, len, rear };
        };
        guard.wait(landing, io, clock.until(if (flight) |due| due.lands else null)) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout => continue,
            error.WaiterLimit => aegis.assert.never("one task waits for a lane"),
        };
    }
}
