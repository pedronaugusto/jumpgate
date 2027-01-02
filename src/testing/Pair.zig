//! Two connections and a network between them, in memory: it delays datagrams, loses some, brings some twice and lets
//! them overtake each other, all drawn from a seed. Time is its own and jumps from one event to the next.
const std = @import("std");
const aegis = @import("aegis");
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const Connection = @import("../connection/Connection.zig");
const options_of = @import("../connection/Options.zig");
const Settings = options_of.Settings;
const Event = @import("../connection/Event.zig").Event;
const Fault = @import("../connection/Fault.zig");
const Instant = time.Instant;
const Span = time.Span;
const Role = wire.Role;
const IpAddress = std.Io.net.IpAddress;
const Space = wire.packet_number.Space;

/// The carrier's own memory. The connections have what the test gives them.
const own = std.testing.allocator;

/// More steps than any test takes: past them something goes round in circles.
const max_steps = 400_000;
/// So often may a step do nothing and time stand still.
const max_idle_steps = 16;

pub const Weather = struct {
    /// How long a datagram takes, and up to how much longer.
    delay: Span = .literal("20ms"),
    jitter: Span = time.zero,
    /// How many of a hundred are lost, and how many come twice.
    lost: u8 = 0,
    doubled: u8 = 0,
    /// The bytes a second that go each way, and how long the row before that line gets before datagrams are dropped.
    rate: ?f64 = null,
    row: Span = .literal("100ms"),
    /// The largest datagram that gets through. A larger one is gone, and nobody is told.
    widest: usize = std.math.maxInt(usize),
    /// What becomes of ECN's marks: they stay, are taken off, are all made that of congestion, or cost the datagram.
    marks: enum { kept, bleached, raised, swallowed } = .kept,
    /// A marked datagram that waits longer than this in the row comes with the mark of congestion.
    marked_past: ?Span = null,
};

/// How far a test that sends without an end may be ahead of its peer. Where a line has no `rate` nothing else bounds what is
/// on its way but the peer's windows, and every step goes through all of it.
pub const most_held = 512 * 1024;

/// The address the client chooses for its first packet: the one of RFC 9001's examples.
pub const original = id("\x83\x94\xc8\xf0\x3e\x51\x57\x08");
pub const client_id = id("client");
pub const server_id = id("server!!");
pub const reset_token: wire.ResetToken = .{ .bytes = @splat(0x77) };

/// Where each end is to begin with.
pub const homes: std.enums.EnumArray(Role, IpAddress) = .init(.{
    .client = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 50_000 } },
    .server = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 2 }, .port = 4433 } },
});

/// The server's second socket, number 1, and the id its client may go there with.
pub const desk: IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 77 }, .port = 5001 } };
pub const at_desk: options_of.Preferred = .{
    .told = .{ .ip4 = desk.ip4, .connection_id = id("the desk"), .reset_token = .{ .bytes = @splat(0x78) } },
    .way = .{ .number = 1 },
};

pub fn id(comptime bytes: []const u8) wire.ConnectionId {
    return wire.ConnectionId.init(bytes) catch |err| switch (err) {
        error.ConnectionIdTooLong => @panic("a test's id is short"),
    };
}

pub const Setup = struct {
    weather: Weather = .{},
    seed: u64 = 1,
    /// Where the connections' memory comes from.
    gpa: std.mem.Allocator = std.testing.allocator,
    client: Settings = settings(1),
    server: Settings = settings(2),
    /// What the client asks to speak. The server speaks `protocols`.
    client_protocols: []const []const u8 = &protocols,
    /// Whether the client has a key, and the server asks for it.
    is_client_known: bool = false,
    /// Whether the client expects another key than the server has.
    is_pin_wrong: bool = false,
    /// Whether each end gives the other as many ids as it takes, as an endpoint does.
    gives_ids: bool = false,
    /// Where the server asks its client to go.
    preferred: ?options_of.Preferred = null,
    /// What the client has of an earlier connection.
    token: []const u8 = "",
    /// The source id of the Retry the server's side has sent.
    retry: ?wire.ConnectionId = null,
    /// What each end has of earlier connections, or for later ones. It outlasts the pair.
    cache: ?*cloak.tls.SessionCache = null,
    tickets: ?*cloak.tls.TicketKeys = null,
    tickets_v2: ?*cloak.tls.TicketKeys = null,
    /// The version an earlier attempt of the client's was led to. Without one it begins in the first of its settings.
    after_negotiation: ?wire.SpokenVersion = null,
    /// Whether the client sends before the handshake is done, and by what the server takes that.
    is_early: bool = false,
    early: ?options_of.EarlyData = null,
    /// The key exchanges the server takes. With none the client's hello has a share for, it asks for another hello.
    server_groups: []const cloak.tls.Group = cloak.tls.Group.default,
};

/// The calendar's time in the tests: January 2027.
pub const wall: aegis.units.Instant(.real, .second, i64) = .fromRaw(1_800_000_000);

pub fn settings(seed: u8) Settings {
    return .{ .seed = @splat(seed), .wall = wall.toTimestamp() };
}

/// One end's raw key.
pub const Key = struct {
    private: cloak.PrivateKey,
    pin: [32]u8,
    info: [cloak.PrivateKey.max_public_key_info]u8,
    info_len: usize,

    pub fn init(seed: u8) !Key {
        const secret: [32]u8 = @splat(seed);
        var key: Key = undefined;
        key.private = try .fromComponents(own, .{ .ed25519 = .{ .seed = &secret } });
        key.info_len = key.private.publicKeyInfo(&key.info).len;
        key.pin = key.private.pin();
        return key;
    }

    pub fn public(key: *const Key) []const u8 {
        return key.info[0..key.info_len];
    }
};

/// `from` and `goal` are where it left and where it was sent to.
const Flight = struct { at: Instant, to: Role, from: IpAddress, goal: IpAddress, mark: wire.Mark, bytes: []u8 };

client: Connection,
server: Connection,
now: Instant,
weather: Weather,
generator: std.Random.DefaultPrng,
flights: std.ArrayList(Flight),
/// Where each end is. What was sent to where it was before is lost.
addresses: std.enums.EnumArray(Role, IpAddress),
/// Another address the client is reached at, besides the one it sends from.
second: ?IpAddress,
/// The addresses of the client's sockets besides its first, number 1 on, and which of all do not work: nothing goes by one,
/// and nothing comes.
others: [3]?IpAddress,
is_dead: [4]bool,
/// Whether nothing goes by the server's second socket, and nothing comes.
is_desk_dead: bool,
/// What the client is given when it wants another way. Null: it has none.
way: ?Connection.Way,
/// When the line towards each end is free again.
free_at: std.enums.EnumArray(Role, Instant),
/// The datagrams and bytes each end has sent.
datagrams: std.enums.EnumArray(Role, u64),
bytes: std.enums.EnumArray(Role, u64),
/// How many of them were too large for the network.
swallowed: std.enums.EnumArray(Role, u64),
/// How many left with a mark, and how many found the row before the line full.
marked: std.enums.EnumArray(Role, u64),
dropped: std.enums.EnumArray(Role, u64),
/// Whether nothing gets through at all.
is_cut: bool,
gives_ids: bool,
/// The ids each end has given besides the handshake's, and those that are nobody's any more.
given: std.enums.EnumArray(Role, u64),
gone: std.enums.EnumArray(Role, u64),
steps: usize,
idle_steps: usize,
server_key: Key,
client_key: Key,
identity: cloak.Identity,
auth: cloak.ClientAuth,
credentials: [1]cloak.tls.Credential,
client_credentials: [1]cloak.tls.ClientCredential,
server_pins: [1][32]u8,
client_pins: [1][32]u8,

const Pair = @This();
const protocols = [_][]const u8{"test"};

/// Makes both ends in place. Nothing has been sent.
pub fn init(pair: *Pair, setup: Setup) !void {
    pair.now = Instant.epoch.saturatingAdd(.literal("1h"));
    pair.weather = setup.weather;
    pair.generator = .init(setup.seed);
    pair.flights = .empty;
    pair.addresses = homes;
    pair.second = null;
    pair.others = @splat(null);
    pair.is_dead = @splat(false);
    pair.is_desk_dead = false;
    pair.way = null;
    pair.free_at = .initFill(pair.now);
    pair.datagrams = .initFill(0);
    pair.bytes = .initFill(0);
    pair.swallowed = .initFill(0);
    pair.marked = .initFill(0);
    pair.dropped = .initFill(0);
    pair.is_cut = false;
    pair.gives_ids = setup.gives_ids;
    pair.given = .initFill(0);
    pair.gone = .initFill(0);
    pair.steps = 0;
    pair.idle_steps = 0;
    pair.server_key = try .init(3);
    errdefer pair.server_key.private.deinit();
    pair.client_key = try .init(4);
    errdefer pair.client_key.private.deinit();
    pair.identity = try .initRawKey(own, pair.server_key.public(), pair.server_key.private, .{});
    errdefer pair.identity.deinit();
    pair.auth = try .initRawKey(own, pair.client_key.public(), pair.client_key.private, .{});
    errdefer pair.auth.deinit();
    pair.credentials = .{.{ .identity = pair.identity }};
    pair.client_credentials = .{.{ .auth = pair.auth }};
    pair.server_pins = .{if (setup.is_pin_wrong) @splat(0) else pair.server_key.pin};
    pair.client_pins = .{pair.client_key.pin};
    try pair.client.init(setup.gpa, pair.now, .{ .client = .{
        .tls = .{
            .identity = .none,
            .verify = .{ .raw_key = .{ .pins = &pair.server_pins } },
            .alpn = setup.client_protocols,
            .credentials = if (setup.is_client_known) &pair.client_credentials else &.{},
            .resumption = if (setup.cache) |cache| .{ .cache = cache } else null,
        },
        .early = setup.is_early,
        .settings = setup.client,
        .address = homes.get(.server),
        .token = setup.token,
        .after_negotiation = setup.after_negotiation,
        .destination = original,
        .local_id = client_id,
    } });
    errdefer pair.client.deinit();
    try pair.server.init(setup.gpa, pair.now, .{ .server = .{
        .tls = .{
            .credentials = &pair.credentials,
            .alpn = &protocols,
            .client_auth = if (setup.is_client_known) .required else .none,
            .client_verify = if (setup.is_client_known) .{ .raw_key = .{ .pins = &pair.client_pins } } else .none,
            .tickets = setup.tickets,
            .groups = setup.server_groups,
        },
        .tickets_v2 = setup.tickets_v2,
        .early = setup.early,
        .settings = setup.server,
        .address = homes.get(.client),
        .original_destination = original,
        .version = setup.after_negotiation orelse setup.client.versions.items[0],
        .retry_source = setup.retry,
        .local_id = server_id,
        .reset_token = reset_token,
        .is_address_validated = setup.retry != null,
        .preferred = setup.preferred,
    } });
}

pub fn deinit(pair: *Pair) void {
    for (pair.flights.items) |flight| own.free(flight.bytes);
    pair.flights.deinit(own);
    pair.client.deinit();
    pair.server.deinit();
    pair.auth.deinit();
    pair.identity.deinit();
    pair.client_key.private.deinit();
    pair.server_key.private.deinit();
    pair.* = undefined;
}

pub fn end(pair: *Pair, role: Role) *Connection {
    return if (role == .client) &pair.client else &pair.server;
}

/// Sends what both ends have to send, and goes on to the next thing that happens.
pub fn step(pair: *Pair) !void {
    pair.steps += 1;
    if (pair.steps > max_steps) return error.EndlessTest;
    try pair.pump();
    const at = pair.nextMoment() orelse return error.NothingHappens;
    if (at.compare(pair.now) == .gt) {
        pair.now = at;
        pair.idle_steps = 0;
    }
    var has_landed = false;
    while (try pair.land()) has_landed = true;
    if (has_landed) return;
    // A deadline that stays though it was served is a fault of the connection.
    pair.idle_steps += 1;
    if (pair.idle_steps > max_idle_steps) return error.DeadlineStays;
    for (std.enums.values(Role)) |role| {
        if (time.isPast(pair.end(role).deadline(), pair.now)) pair.end(role).expire(pair.now);
    }
    try pair.pump();
}

/// Lands the first datagram that is due, and sends what both ends have to send then. False where none is due.
pub fn land(pair: *Pair) !bool {
    const flight = pair.takeDue() orelse return false;
    defer own.free(flight.bytes);
    const via = pair.socketAt(flight.to, &flight.goal) orelse return true;
    pair.end(flight.to).receive(pair.now, via, &flight.from, flight.mark, flight.bytes);
    try pair.pump();
    return true;
}

/// The number of an end's socket that is reached at an address. Null where none is, or one that does not work.
fn socketAt(pair: *const Pair, role: Role, address: *const IpAddress) ?u8 {
    const is_first = pair.addresses.getPtrConst(role).eql(address);
    if (role == .server) return if (is_first) 0 else if (desk.eql(address) and !pair.is_desk_dead) 1 else null;
    const is_second = if (pair.second) |*second| second.eql(address) else false;
    if (is_first or is_second) return if (pair.is_dead[0]) null else 0;
    for (&pair.others, 1..) |*other, number| {
        const there = if (other.*) |*there| there else continue;
        if (there.eql(address)) return if (pair.is_dead[number]) null else @intCast(number); // safe: there are three
    }
    return null;
}

/// Where a datagram comes from that an end sends by its socket `via`. Null where that does not work.
fn sourceOf(pair: *const Pair, role: Role, via: u8) ?IpAddress {
    if (role == .server) return if (via == 0) pair.addresses.get(.server) else if (pair.is_desk_dead) null else desk;
    if (pair.is_dead[via]) return null;
    return if (via == 0) pair.addresses.get(.client) else pair.others[via - 1];
}

/// Steps until both ends know that the handshake is done.
pub fn handshake(pair: *Pair) !void {
    while (!pair.client.state.is_confirmed or !pair.server.state.is_confirmed) {
        if (!pair.client.state.lifetime.isAlive() or !pair.server.state.lifetime.isAlive()) return error.ConnectionOver;
        try pair.step();
    }
}

/// Lets so much time pass, with all that happens in it.
pub fn pass(pair: *Pair, span: Span) !void {
    const until = pair.now.saturatingAdd(span);
    try pair.pump();
    while (pair.nextMoment()) |at| {
        if (at.compare(until) == .gt) break;
        try pair.step();
    }
    pair.now = until;
}

/// Hands the network what both ends have to send.
pub fn pump(pair: *Pair) !void {
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    if (pair.client.wantsWay()) {
        if (pair.way) |*way| try pair.client.move(pair.now, way, .silent) else pair.client.noWay(pair.now);
    }
    for (std.enums.values(Role)) |role| {
        if (pair.gives_ids) pair.giveIds(role);
        var many: usize = 0;
        while (pair.end(role).send(pair.now, &buffer)) |outgoing| {
            many += 1;
            if (many > 100_000) return error.EndlessSending;
            pair.datagrams.getPtr(role).* += 1;
            pair.bytes.getPtr(role).* += outgoing.bytes.len;
            try pair.carry(role, &outgoing);
        }
    }
}

/// What an endpoint does for a connection: its peer has as many ids as it may, and those it gave up go.
fn giveIds(pair: *Pair, role: Role) void {
    const connection = pair.end(role);
    while (connection.takeGoneId() != null) pair.gone.getPtr(role).* += 1;
    while (connection.wantsId()) {
        var bytes: [20]u8 = undefined;
        pair.generator.random().bytes(&bytes);
        const new = wire.ConnectionId.init(bytes[0..connection.state.local_id.len()]) catch |err| switch (err) {
            error.ConnectionIdTooLong => @panic("a test's id is short"),
        };
        connection.giveId(&new, &.{ .bytes = bytes[0..16].* });
        pair.given.getPtr(role).* += 1;
    }
}

/// Gives an end a datagram at once, as from the other's address.
pub fn bring(pair: *Pair, to: Role, datagram: []u8) void {
    pair.end(to).receive(pair.now, 0, pair.addresses.getPtrConst(to.peer()), .none, datagram);
}

/// Puts a datagram of `from` on its way, or loses it.
pub fn carry(pair: *Pair, from: Role, outgoing: *const Connection.Outgoing) !void {
    const random = pair.generator.random();
    const weather = &pair.weather;
    var sent = outgoing.*;
    if (sent.mark != .none) pair.marked.getPtr(from).* += 1;
    if (pair.is_cut or random.uintLessThan(u8, 100) < weather.lost) return;
    if (sent.bytes.len > weather.widest or (sent.mark != .none and weather.marks == .swallowed)) {
        pair.swallowed.getPtr(from).* += 1;
        return;
    }
    if (weather.marks == .bleached) sent.mark = .none;
    if (weather.marks == .raised and sent.mark != .none) sent.mark = .ce;
    var leaves = pair.now;
    if (weather.rate) |rate| {
        const free = pair.free_at.getPtr(from.peer());
        const begins = if (free.compare(pair.now) == .gt) free.* else pair.now;
        const waits = time.between(pair.now, begins);
        if (waits.compare(weather.row) == .gt) {
            pair.dropped.getPtr(from).* += 1;
            return;
        }
        if (weather.marked_past) |past| if (sent.mark != .none and waits.compare(past) == .gt) {
            sent.mark = .ce;
        };
        leaves = begins.saturatingAdd(time.fromSeconds(@as(f64, @floatFromInt(sent.bytes.len)) / rate));
        free.* = leaves;
    }
    try pair.launch(from, &sent, leaves);
    if (random.uintLessThan(u8, 100) < weather.doubled) try pair.launch(from, &sent, leaves);
}

fn launch(pair: *Pair, from: Role, outgoing: *const Connection.Outgoing, leaves: Instant) !void {
    const source = pair.sourceOf(from, outgoing.via) orelse return;
    const extra = time.scaled(pair.weather.jitter, pair.generator.random().uintLessThan(u16, 1000), 1000);
    const bytes = try own.dupe(u8, outgoing.bytes);
    errdefer own.free(bytes);
    try pair.flights.append(own, .{
        .at = leaves.saturatingAdd(pair.weather.delay).saturatingAdd(extra),
        .to = from.peer(),
        .from = source,
        .goal = outgoing.to,
        .mark = outgoing.mark,
        .bytes = bytes,
    });
}

/// The next datagram that has landed: the earliest, and of two at once the one sent first.
fn takeDue(pair: *Pair) ?Flight {
    const index = pair.earliestFlight() orelse return null;
    if (!time.isDue(pair.flights.items[index].at, pair.now)) return null;
    return pair.flights.orderedRemove(index);
}

fn earliestFlight(pair: *const Pair) ?usize {
    var first: ?usize = null;
    for (pair.flights.items, 0..) |flight, i| {
        if (first == null or flight.at.compare(pair.flights.items[first.?].at) == .lt) first = i;
    }
    return first;
}

pub fn nextMoment(pair: *const Pair) ?Instant {
    var at = time.earliest(pair.client.deadline(), pair.server.deadline());
    if (pair.earliestFlight()) |index| at = time.earliest(at, pair.flights.items[index].at);
    return at;
}

/// Throws away what is on its way to one end.
pub fn loseTo(pair: *Pair, to: Role) void {
    var index = pair.flights.items.len;
    while (index > 0) {
        index -= 1;
        if (pair.flights.items[index].to == to) own.free(pair.flights.orderedRemove(index).bytes);
    }
}

/// Throws away what is on its way.
pub fn loseAll(pair: *Pair) void {
    for (pair.flights.items) |flight| own.free(flight.bytes);
    pair.flights.clearRetainingCapacity();
}

/// The next event of the kind `kind` an end has now. Others before it are passed over.
pub fn heard(pair: *Pair, role: Role, kind: std.meta.Tag(Event)) ?Event {
    while (pair.end(role).next()) |event| if (event == kind) return event;
    return null;
}

/// Steps until an end has an event of this kind.
pub fn wait(pair: *Pair, role: Role, kind: std.meta.Tag(Event)) !Event {
    while (true) {
        if (pair.heard(role, kind)) |event| return event;
        try pair.step();
    }
}

/// Has the other end get a packet from `from` with just these bytes as its frames, at once and with the right keys:
/// what a peer that breaks the rules would send.
pub fn forge(pair: *Pair, from: Role, space: Space, payload: []const u8) !void {
    return pair.forgeIn(from, switch (space) {
        .initial => .initial,
        .handshake => .handshake,
        .application => .one_rtt,
    }, payload);
}

/// `forge` in a packet of this type, so that it can be early data.
pub fn forgeIn(pair: *Pair, from: Role, kind: wire.packet.Type, payload: []const u8) !void {
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    pair.bring(from.peer(), try pair.sealed(from, kind, payload, &buffer));
}

/// The datagram `forge` brings, written into `buffer`. `from` counts it as sent.
fn sealed(pair: *Pair, from: Role, kind: wire.packet.Type, payload: []const u8, buffer: *[Connection.max_datagram_size]u8) ![]u8 {
    const state = &pair.end(from).state;
    const space = kind.space();
    const number = state.recovery.number(space).?;
    const destination = state.peerId().*;
    const header: wire.packet.Header = switch (kind) {
        .initial => .{ .initial = .{ .version = state.keyring.version, .destination = destination, .source = state.local_id } },
        .zero_rtt => .{ .zero_rtt = .{ .version = state.keyring.original, .destination = destination, .source = state.local_id } },
        .handshake => .{ .handshake = .{ .version = state.keyring.version, .destination = destination, .source = state.local_id } },
        .one_rtt => .{ .one_rtt = .{ .destination = destination, .key_phase = state.keyring.phase } },
    };
    const draft: wire.packet.Draft = try .begin(buffer, &header, try wire.packet_number.truncate(number, state.recovery.largestAcknowledged(space)));
    @memcpy(draft.room()[0..payload.len], payload);
    const finished = try draft.finish(payload.len, if (space == .initial) wire.packet.min_initial_datagram else 0);
    try state.keyring.seal(&finished, number);
    state.recovery.sent(pair.now, space, .{ .size = 0, .eliciting = false, .in_flight = false, .records = &.{} }, pair.generator.random());
    return finished.bytes;
}

/// `forge` in a 1-RTT packet, with frames.
pub fn say(pair: *Pair, from: Role, frames: []const wire.Frame) !void {
    var payload: [Connection.max_datagram_size]u8 = undefined;
    var w: std.Io.Writer = .fixed(&payload);
    for (frames) |frame| try frame.write(&w);
    return pair.forge(from, .application, w.buffered());
}

/// `say`, and the network brings the packet twice.
pub fn sayTwice(pair: *Pair, from: Role, frames: []const wire.Frame) !void {
    var payload: [Connection.max_datagram_size]u8 = undefined;
    var w: std.Io.Writer = .fixed(&payload);
    for (frames) |frame| try frame.write(&w);
    var buffer: [Connection.max_datagram_size]u8 = undefined;
    const datagram = try pair.sealed(from, .one_rtt, w.buffered(), &buffer);
    // Opening it changes its bytes.
    var copy: [Connection.max_datagram_size]u8 = undefined;
    @memcpy(copy[0..datagram.len], datagram);
    pair.bring(from.peer(), datagram);
    pair.bring(from.peer(), copy[0..datagram.len]);
}

/// Checks that an end has closed for this fault of its peer's, and that the peer hears this code.
pub fn expectFault(pair: *Pair, role: Role, fault: Fault.PeerError, code: wire.Code) !void {
    const event = pair.heard(role, .closed) orelse return error.StillOpen;
    if (event.closed != .fault or event.closed.fault != fault) return error.OtherEnding;
    const told = try pair.wait(role.peer(), .closed);
    if (told.closed != .peer or told.closed.peer != .transport) return error.OtherEnding;
    try std.testing.expectEqual(code, told.closed.peer.transport.code);
}
