//! Whose a datagram is (RFC 9000 §5.2). It knows the connections of one endpoint by their ids, meets the clients that come,
//! and answers for connections that are not there: a version nobody speaks, an address to be proven, a connection that is
//! gone. It does no I/O, reads no clock and knows nothing of a connection but its ids: `Entry` lies in whatever the
//! caller keeps for one.
//!
//! ```
//! switch (dispatch.route(now, &from, datagram, &room)) {
//!     .known => |entry| ...       the connection's: hand it over
//!     .new => |arrival| ...       a client's first: `admit` it, or answer with `refuse` or `retry`
//!     .ahead => |first| ...       early data of a client whose first packet has not come: keep a few, for when it does
//!     .answer => |bytes| ...      send these back
//!     .sibling => |number| ...    another endpoint's of the same port: its own `route` knows more
//!     .stray => ...               nobody's here. Another of the port may be told so by it that a connection is gone:
//!                                 `endedBy` of each says. If of none, `answerStray`
//!     .foreign => ...             not QUIC's: the program's own
//!     .dropped => ...             nobody's
//! }
//! ```
const std = @import("std");
const aegis = @import("aegis");
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const Keyring = @import("../connection/Keyring.zig");
const Table = @import("Table.zig");
const Keys = @import("Keys.zig");
const Allowance = @import("Allowance.zig");
const Common = @import("Common.zig");
const Spent = @import("Spent.zig");
const token = @import("token.zig");
const name = @import("name.zig");
const answers = @import("answers.zig");
const ConnectionId = wire.ConnectionId;
const Instant = time.Instant;
const IpAddress = std.Io.net.IpAddress;
const Allocator = std.mem.Allocator;

pub const Entry = Table.Entry;
pub const Stage = Table.Stage;
pub const Lifetimes = token.Lifetimes;
pub const Date = token.Date;

/// Room for an answer.
pub const Room = [answers.max_len]u8;
/// The bytes of a server's secret.
pub const secret_len = Keys.secret_len;
/// The bytes of a token for a later connection.
pub const token_len = token.len;
/// The least a client's first id has (RFC 9000 §7.2).
const least_first_id = 8;
/// The share of the clients that wait whose address may be unproven: one in so many, and so many at most. The rest of the
/// row is for those who brought a token.
const unproven_share = 8;
const most_unproven = 64;
/// The share of the clients that wait, and of the handshakes that go on, that one address may have before others go first:
/// one in so many, and a /48 of IPv6 twice that. So many handshakes an address has in any case.
const crowd_share = 4;
const least_crowd = 4;
/// How many counts there are of what comes from one address: 16 KiB of them for the clients that wait, and as many for the
/// handshakes. Two addresses that meet in one share it, so by chance one in 2048 goes after others with an address that has
/// its share. Few handshakes go on at a time: strangers alone do not fill a count.
const crowds = 4096;

/// What strangers can have this end keep and do.
pub const Limits = struct {
    /// Connections in all, those that begin among them. Past it a client is refused with a word.
    connections: u32 = 100_000,
    /// Clients that came and wait for the program to take them. With an eighth of it, one at least and 64 at most, waiting
    /// without a token, a client is asked to come again with one, so that the rest is kept for those who show that their
    /// address is their own. So is one whose address has a quarter of the handshakes already, four at least, and every one
    /// while others with a token wait and those without have such a quarter.
    ///
    /// Past all of it their packets are dropped, and they send again, a second later. So are those of one address past a
    /// quarter of it. An address of IPv6 is its first 64 bits here, and those that begin with the same 48 have half of it
    /// together.
    ///
    /// Each has its entry and its first datagram or two, some 2.5 KiB: about 10 MB when all wait. A server that comes back
    /// has all its players in the row at once.
    waiting: u32 = 4096,
    /// Handshakes that go on with addresses nobody has proven. Past it a client is asked to come again with a token, which
    /// costs it a round trip and this end no memory. 0 asks everyone.
    unproven: u32 = 512,
    /// Answers a second to datagrams that belong to no connection. A Retry is not counted: that is how a client gets in.
    answers: u32 = 1000,
    lifetimes: Lifetimes = .{},
    /// How many tokens of earlier connections are remembered at least once they were brought, so that each is believed once
    /// for as long as it is good. Up to four bytes for each, once the first came. 0: none is believed.
    tokens: u32 = 65_536,
};

pub const Options = struct {
    /// Random bytes for this endpoint alone.
    seed: [32]u8,
    /// The secret of `Keys`: kept over a restart, and one for all endpoints of a port.
    secret: *const [Keys.secret_len]u8,
    /// The calendar's time at the moment `init` is called.
    wall: std.Io.Timestamp,
    /// This endpoint's number, and how many there are on its port.
    number: u8 = 0,
    siblings: u8 = 1,
    /// What those have together. Null for one alone, which counts for itself.
    common: ?*Common = null,
    /// Whether it receives for all of them: it gives each new client to one, by the id that client chose.
    is_dealing: bool = false,
    /// Whether clients are met at all.
    is_serving: bool,
    /// The versions clients are met in. To one that comes in another these are listed.
    versions: wire.VersionOrder = .default,
    limits: Limits = .{},
};

/// A client's first packet, and what it shows of its sender.
pub const Arrival = struct {
    from: IpAddress,
    /// When it came.
    at: Instant,
    /// Where the packet went.
    destination: ConnectionId,
    /// How the client is sent to.
    source: ConnectionId,
    /// Where the client sent its very first packet: `destination`, but after a Retry.
    original: ConnectionId,
    /// The packet's version.
    version: wire.SpokenVersion,
    /// Whether it answers a Retry of ours.
    is_retried: bool = false,
    /// Whether the address is the client's own.
    is_proven: bool = false,
    /// Private: the token of an earlier connection that says so. `admit` has it count no more.
    brought: ?token.Mark = null,

    /// The source id of the Retry there was, as `Options.Server.retry_source` asks for it.
    pub fn retrySource(arrival: *const Arrival) ?ConnectionId {
        return if (arrival.is_retried) arrival.destination else null;
    }
};

pub const Route = union(enum) {
    known: *Entry,
    new: Arrival,
    /// Early data that overtook its client's first packet, which goes to the same id (RFC 9001 §5.7). Nothing of it was
    /// checked: whoever keeps it bounds how much, and does not answer.
    ahead: ConnectionId,
    /// Lies in the room given to `route`.
    answer: []const u8,
    /// The number of the endpoint whose id it has. Its own `route` knows more.
    sibling: u8,
    /// The number of the endpoint a new client is given to, whose `routeDealt` meets it.
    dealt: u8,
    /// It has no id known here, and may be a peer's word that a connection of another endpoint's is gone (RFC 9000 §10.3).
    /// So many are asked about as `Limits.answers` allows.
    stray,
    foreign,
    dropped,
};

/// What became of datagrams that belong to no connection here.
pub const Counts = struct {
    /// Could not be read or opened, came in a datagram that is too small, or from port 0, which nothing can be sent to.
    unreadable: u64 = 0,
    /// To an id nobody has, and not answered.
    unknown: u64 = 0,
    /// First packets dropped because too many clients waited.
    crowded: u64 = 0,
    /// Clients refused because there are as many connections as may be, or for a bad token.
    refused: u64 = 0,
    /// Clients asked to come again with a token.
    retried: u64 = 0,
    /// Answers that were not sent because too many went before.
    unanswered: u64 = 0,
    /// Clients forgotten because the program did not take them in time.
    outwaited: u64 = 0,
};

table: Table,
keys: Keys,
random: aegis.Secret(std.Random.DefaultCsprng),
allowance: Allowance,
spent: Spent,
limits: Limits,
started: Instant,
wall: std.Io.Timestamp,
number: u8,
siblings: u8,
common: ?*Common,
is_dealing: bool,
is_serving: bool,
versions: wire.VersionOrder,
/// Entries that are not absent, those of them that wait for the program, and those with an address nobody has proven.
connections: u32 = 0,
waiting: u32 = 0,
unproven: u32 = 0,
/// Those that are in both.
waiting_unproven: u32 = 0,
/// Those whose handshakes go on, and how many tasks the program has that would run one more. The caller sets that.
shaking: u32 = 0,
idle: u32 = 0,
/// How many of the clients that wait, and of the handshakes, came from each address. Those that proved it are counted apart:
/// whoever writes another's address on its packets takes nothing of that one's share.
crowd_key: [Table.key_len]u8,
waiting_from: Tally = .{},
shaking_from: Tally = .{},
counts: Counts = .{},

const Dispatch = @This();

/// Private: how many there are of something from each address.
pub const Tally = struct {
    counts: [crowds]u32 = @splat(0),

    fn add(tally: *Tally, crowd: Table.Crowd) void {
        tally.counts[crowd.host] += 1;
        if (crowd.site) |site| tally.counts[site] += 1;
    }

    fn remove(tally: *Tally, crowd: Table.Crowd) void {
        tally.counts[crowd.host] -= 1;
        if (crowd.site) |site| tally.counts[site] -= 1;
    }

    /// Whether an address has `most` of them, or its /48 twice as many.
    fn reaches(tally: *const Tally, crowd: Table.Crowd, most: u32) bool {
        if (tally.counts[crowd.host] >= most) return true;
        return if (crowd.site) |site| tally.counts[site] >= most *| 2 else false;
    }
};

/// Makes one in place: it holds keys and is not copied.
pub fn init(dispatch: *Dispatch, now: Instant, options: *const Options) void {
    aegis.assert.invariant(options.number < options.siblings, "an endpoint's number is below their count");
    dispatch.* = .{
        .table = undefined,
        .keys = undefined,
        .random = .init(.init(options.seed)),
        .allowance = .init(now, options.limits.answers),
        .spent = .init(options.limits.tokens, .fromTimestampClamped(options.wall, .down)),
        .limits = options.limits,
        .started = now,
        .wall = options.wall,
        .number = options.number,
        .siblings = options.siblings,
        .common = options.common,
        .is_dealing = options.is_dealing,
        .is_serving = options.is_serving,
        .versions = options.versions,
        .crowd_key = undefined,
    };
    if (options.common) |common| if (options.is_serving) common.open(options.number);
    dispatch.drawer().bytes(&dispatch.crowd_key);
    dispatch.keys.init(options.secret);
    var key: [Table.key_len]u8 = undefined;
    dispatch.drawer().bytes(&key);
    dispatch.table = .init(key);
}

/// All entries are gone before.
pub fn deinit(dispatch: *Dispatch, gpa: Allocator) void {
    dispatch.table.deinit(gpa);
    dispatch.spent.deinit(gpa);
    dispatch.keys.deinit();
    dispatch.random.deinit();
    dispatch.* = undefined;
}

fn drawer(dispatch: *Dispatch) std.Random {
    return dispatch.random.exposeMut().random();
}

/// The calendar's time: what it was at the start, and what has passed.
fn date(dispatch: *const Dispatch, now: Instant) Date {
    const passed = time.between(dispatch.started, now).toIoDuration();
    return .fromTimestampClamped(dispatch.wall.addDuration(passed), .down);
}

/// Meets no client from here on. Those that come are given to the endpoints of the port that do.
pub fn stopServing(dispatch: *Dispatch) void {
    dispatch.is_serving = false;
    if (dispatch.common) |common| common.shut(dispatch.number);
}

/// Whose `datagram` is, which came from `from` at `now`. Its bytes are as they were after, but for one that is dropped.
pub fn route(dispatch: *Dispatch, now: Instant, from: *const IpAddress, datagram: []u8, room: *Room) Route {
    return dispatch.routeAny(now, from, datagram, false, room);
}

/// `route` for what another endpoint `dealt` to this one: a client is met here, whomever its id names.
pub fn routeDealt(dispatch: *Dispatch, now: Instant, from: *const IpAddress, datagram: []u8, room: *Room) Route {
    return dispatch.routeAny(now, from, datagram, true, room);
}

fn routeAny(dispatch: *Dispatch, now: Instant, from: *const IpAddress, datagram: []u8, is_dealt: bool, room: *Room) Route {
    if (from.getPort() == 0) return dispatch.drop(.unreadable);
    if (isForeign(datagram)) return .foreign;
    const packet = wire.invariant.parse(datagram) catch |err| switch (err) {
        error.Truncated => return dispatch.drop(.unreadable),
    };
    return switch (packet) {
        .short => |short| dispatch.routeShort(now, &short, datagram, room),
        .long => |*long| dispatch.routeLong(now, from, long, datagram, is_dealt, room),
    };
}

/// Every packet of versions 1 and 2 has the second bit set, and so has whatever else we send. What does not is another
/// protocol's (RFC 9443), or a Version Negotiation packet, where the bit is only asked for.
fn isForeign(datagram: []const u8) bool {
    if (datagram.len == 0) return true;
    if ((datagram[0] & 0x40) != 0) return false;
    const is_long = (datagram[0] & wire.invariant.long_form) != 0;
    return !(is_long and datagram.len >= 5 and std.mem.allEqual(u8, datagram[1..5], 0));
}

fn drop(dispatch: *Dispatch, comptime why: std.meta.FieldEnum(Counts)) Route {
    @field(dispatch.counts, @tagName(why)) += 1;
    return .dropped;
}

fn routeShort(
    dispatch: *Dispatch,
    now: Instant,
    short: *const wire.invariant.Short,
    datagram: []const u8,
    room: *Room,
) Route {
    const id = idOf(short) orelse return dispatch.drop(.unreadable);
    if (dispatch.table.find(&id)) |entry| return .{ .known = entry };
    // The peer may have forgotten one of ours: such a datagram goes to no id at all, though its bytes may look like another
    // endpoint's (§10.3.1).
    if (dispatch.endedBy(datagram)) |entry| return .{ .known = entry };
    if (dispatch.namedBy(&id)) |number| if (number != dispatch.number) return .{ .sibling = number };
    if (datagram.len < wire.ResetToken.len) return dispatch.drop(.unreadable);
    // Asking the others costs each its lock, so garbage has them asked no more often than it is answered.
    if (dispatch.siblings > 1) return if (dispatch.allowance.take(now)) .stray else dispatch.drop(.unanswered);
    const answer = dispatch.sayGone(&id, datagram.len, room) orelse return dispatch.drop(.unknown);
    if (!dispatch.allowance.take(now)) return dispatch.drop(.unanswered);
    return .{ .answer = answer };
}

/// Our id in a short header. Null where the datagram is too small for one.
fn idOf(short: *const wire.invariant.Short) ?ConnectionId {
    const bytes = short.destination(name.len) catch |err| switch (err) {
        error.Truncated => return null,
    };
    return ConnectionId.init(bytes) catch aegis.assert.never("our ids are short");
}

/// The connection here that `datagram` says is gone, by the token at its end.
pub fn endedBy(dispatch: *Dispatch, datagram: []const u8) ?*Entry {
    if (datagram.len < wire.ResetToken.len) return null;
    return dispatch.table.findReset(datagram[datagram.len - wire.ResetToken.len ..][0..wire.ResetToken.len]);
}

/// What to answer to a datagram `route` called a stray, where no other endpoint knows it: that its connection is gone. Null
/// where the id is none of ours.
pub fn answerStray(dispatch: *Dispatch, datagram: []const u8, room: *Room) ?[]const u8 {
    const packet = wire.invariant.parse(datagram) catch |err| switch (err) {
        error.Truncated => aegis.assert.never("`route` has read it"),
    };
    const id = switch (packet) {
        .short => |*short| idOf(short) orelse aegis.assert.never("`route` has read its id"),
        .long => aegis.assert.never("a stray has a short header"),
    };
    return dispatch.sayGone(&id, datagram.len, room) orelse {
        dispatch.counts.unknown += 1;
        return null;
    };
}

/// The reset for a connection of this endpoint's that is not there. Null where the id is none it may have made, or what
/// came, of `len` bytes, is too short to be answered.
fn sayGone(dispatch: *Dispatch, id: *const ConnectionId, len: usize, room: *Room) ?[]const u8 {
    if (!dispatch.is_serving or name.endpointOf(id) != dispatch.number) return null;
    const reset_token = dispatch.keys.resetToken(id);
    return answers.reset(room, len, &reset_token, dispatch.drawer());
}

/// The number of the endpoint an id belongs to, if there is one with it.
fn namedBy(dispatch: *const Dispatch, id: *const ConnectionId) ?u8 {
    const number = name.endpointOf(id) orelse return null;
    return if (number < dispatch.siblings) number else null;
}

/// Whether the endpoint with this number meets clients.
fn doesServe(dispatch: *const Dispatch, number: u8) bool {
    if (number == dispatch.number) return dispatch.is_serving;
    return if (dispatch.common) |common| common.isOpen(number) else true;
}

/// Whom a client is given to, by the id it chose: always the same one, for as long as that one meets clients, so that all
/// first packets of one client come to one endpoint. Null where nobody does. The key is this endpoint's own, so nobody can
/// tell beforehand who that is.
fn dealtTo(dispatch: *const Dispatch, id: []const u8) ?u8 {
    const drawn = Table.Hash.toInt(id, &dispatch.crowd_key);
    const first: u8 = @intCast(drawn % dispatch.siblings); // safe: below their count
    if (dispatch.doesServe(first)) return first;
    var many: u8 = 0;
    for (0..dispatch.siblings) |number| many += @intFromBool(dispatch.doesServe(@intCast(number))); // safe: below their count
    if (many == 0) return null;
    var passed = (drawn / dispatch.siblings) % many;
    for (0..dispatch.siblings) |index| {
        const number: u8 = @intCast(index); // safe: below their count
        if (!dispatch.doesServe(number)) continue;
        if (passed == 0) return number;
        passed -= 1;
    }
    // One stopped meanwhile. The client comes again.
    return null;
}

/// Gives a client that comes to this endpoint to another.
fn dealOn(dispatch: *Dispatch, id: []const u8) Route {
    return .{ .dealt = dispatch.dealtTo(id) orelse return dispatch.drop(.unknown) };
}

fn routeLong(
    dispatch: *Dispatch,
    now: Instant,
    from: *const IpAddress,
    long: *const wire.invariant.Long,
    datagram: []u8,
    is_dealt: bool,
    room: *Room,
) Route {
    const spoken = long.version.spoken();
    if (spoken == null and long.version != .negotiation) return dispatch.answerVersion(now, long, datagram.len, room);
    const id = ConnectionId.init(long.destination) catch |err| switch (err) {
        error.ConnectionIdTooLong => return dispatch.drop(.unreadable),
    };
    if (dispatch.table.find(&id)) |entry| return .{ .known = entry };
    // A client may choose an id that names an endpoint, and one that answers a Retry has one that does: it is that one's.
    const named = if (is_dealt) dispatch.number else dispatch.namedBy(&id);
    if (named) |number| if (number != dispatch.number) return .{ .sibling = number };
    const version = spoken orelse return dispatch.drop(.unknown);
    // Clients are met in those the program permits. A connection that this end began may be in another.
    if (!dispatch.versions.contains(version)) return dispatch.answerVersion(now, long, datagram.len, room);
    if (!dispatch.is_serving) return dispatch.dealOn(id.slice());
    if (named == null and dispatch.is_dealing) {
        // It meets clients itself, whoever stopped meanwhile.
        const number = dispatch.dealtTo(id.slice()) orelse dispatch.number;
        if (number != dispatch.number) return .{ .dealt = number };
    }
    return dispatch.meet(now, from, datagram, room);
}

/// A version clients are not met in. A client's first datagram is large, whatever its version: a small one is no client's
/// (§5.2.2).
fn answerVersion(dispatch: *Dispatch, now: Instant, long: *const wire.invariant.Long, len: usize, room: *Room) Route {
    if (len < wire.packet.min_initial_datagram) return dispatch.drop(.unreadable);
    if (!dispatch.is_serving) return dispatch.dealOn(long.destination);
    if (!dispatch.allowance.take(now)) return dispatch.drop(.unanswered);
    return .{ .answer = answers.negotiation(room, &dispatch.versions, long, dispatch.drawer()) };
}

/// A packet to an id nobody has: a client's first, or nothing.
fn meet(dispatch: *Dispatch, now: Instant, from: *const IpAddress, datagram: []u8, room: *Room) Route {
    if (datagram.len < wire.packet.min_initial_datagram and !wire.packet.beginsEarly(datagram)) return dispatch.drop(.unreadable);
    var packets: wire.packet.Packets = .init(datagram, .literal(name.len));
    const packet = (packets.next() catch |err| switch (err) {
        error.Truncated, error.NoFixedBit, error.NoSample, error.OtherDestination, error.EmptyRetryToken, error.NoVersions, error.ConnectionIdTooLong => return dispatch.drop(.unreadable),
    }) orelse return dispatch.drop(.unreadable);
    const sealed = switch (packet) {
        .sealed => |sealed| sealed,
        .retry, .negotiation, .unsupported => return dispatch.drop(.unknown),
    };
    if (sealed.type != .initial and sealed.type != .zero_rtt) return dispatch.drop(.unknown);
    if (sealed.destination.len() < least_first_id) return dispatch.drop(.unreadable);
    if (sealed.type == .zero_rtt) return .{ .ahead = sealed.destination };
    var arrival: Arrival = .{
        .from = from.*,
        .at = now,
        .destination = sealed.destination,
        .source = sealed.source,
        .original = sealed.destination,
        .version = sealed.version orelse aegis.assert.never("a long header says its version"),
    };
    if (sealed.token.len > 0) switch (token.open(sealed.token, &dispatch.keys, dispatch.date(now), dispatch.limits.lifetimes, .{ .address = from, .version = arrival.version }, &sealed.destination)) {
        .retry => |original| {
            arrival.original = original;
            arrival.is_retried = true;
            arrival.is_proven = true;
        },
        // One that was here before is as none (§8.1.4).
        .address => |mark| if (!dispatch.hasSeen(&mark)) {
            arrival.is_proven = true;
            arrival.brought = mark;
        },
        // It will not get another Retry, so it is told (§8.1.3).
        .refused => return dispatch.turnAway(now, &arrival, .invalid_token, "", room),
        .unknown => {},
    };
    if (dispatch.isFull()) return dispatch.turnAway(now, &arrival, .connection_refused, "full", room);
    const crowd = dispatch.crowdOf(from, arrival.is_proven);
    if (!arrival.is_proven and (dispatch.isPressed() or dispatch.hasMany(crowd))) return .{ .answer = dispatch.retry(now, &arrival, room) orelse aegis.assert.never("no Retry came before") };
    if (dispatch.waiting >= dispatch.limits.waiting) return dispatch.drop(.crowded);
    if (dispatch.waiting_from.reaches(crowd, @max(1, dispatch.limits.waiting / crowd_share))) return dispatch.drop(.crowded);
    // Last, as it costs the most: what is told no or asked to come again needs no opening.
    if (!isSealed(&sealed, arrival.version)) return dispatch.drop(.unreadable);
    return .{ .new = arrival };
}

fn isFull(dispatch: *const Dispatch) bool {
    const many = if (dispatch.common) |common| common.many() else dispatch.connections;
    return many >= dispatch.limits.connections;
}

/// Whether a client came with a token before.
fn hasSeen(dispatch: *Dispatch, mark: *const token.Mark) bool {
    return if (dispatch.common) |common| common.hasSeen(mark) else dispatch.spent.has(mark);
}

/// Has a token believed no more.
fn spend(dispatch: *Dispatch, gpa: Allocator, mark: *const token.Mark, at: Instant) AdmitError!void {
    const lifetime = dispatch.limits.lifetimes.address;
    if (dispatch.common) |common| return if (common.spend(mark, dispatch.date(at), lifetime)) {} else error.Overtaken;
    return dispatch.spent.add(gpa, mark, dispatch.date(at), lifetime);
}

/// Whether a client has to prove its address before anything is kept for it.
pub fn isPressed(dispatch: *const Dispatch) bool {
    if (dispatch.unproven >= dispatch.limits.unproven) return true;
    if (dispatch.waiting_unproven >= std.math.clamp(dispatch.limits.waiting / unproven_share, 1, most_unproven)) return true;
    // It would be passed over: with a token it is not.
    return dispatch.waiting > dispatch.waiting_unproven and dispatch.haveStrangersTheirShare();
}

/// Which counts are an address's. Whoever has one address of IPv6 has the 2^64 beside it, so those are one, and may have as
/// many of those as a /48 holds; but the addresses of IPv4 written as such are each its own.
fn crowdOf(dispatch: *const Dispatch, from: *const IpAddress, is_proven: bool) Table.Crowd {
    const v4_mapped = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    return switch (from.*) {
        .ip4 => |*ip| .{ .host = dispatch.countOf(&ip.bytes, is_proven) },
        .ip6 => |*ip| if (std.mem.startsWith(u8, &ip.bytes, &v4_mapped))
            .{ .host = dispatch.countOf(ip.bytes[v4_mapped.len..], is_proven) }
        else
            .{ .host = dispatch.countOf(ip.bytes[0..8], is_proven), .site = dispatch.countOf(ip.bytes[0..6], is_proven) },
    };
}

fn countOf(dispatch: *const Dispatch, bytes: []const u8, is_proven: bool) u16 {
    const half: u16 = @intCast(Table.Hash.toInt(bytes, &dispatch.crowd_key) % (crowds / 2)); // safe: below 2048
    // `shakingBeside` tells the two apart by this.
    return half * 2 + @intFromBool(is_proven);
}

/// How many handshakes one address may have before others go first.
fn share(dispatch: *const Dispatch) u32 {
    return @max(least_crowd, (dispatch.shaking + dispatch.idle) / crowd_share);
}

/// Whether an address has its share of the handshakes once those of its clients that wait are among them.
fn hasMany(dispatch: *const Dispatch, crowd: Table.Crowd) bool {
    const most = dispatch.share();
    const waiting = &dispatch.waiting_from.counts;
    const shaking = &dispatch.shaking_from.counts;
    if (waiting[crowd.host] + shaking[crowd.host] >= most) return true;
    return if (crowd.site) |site| waiting[site] + shaking[site] >= most * 2 else false;
}

/// Whether the address of a client has its share of the handshakes now. Clients of others go first then.
///
/// To one that has not proven it, those of the clients that have count too: so nobody has a share with a token and another
/// without. The other way round they do not: whoever writes another's address on its packets takes nothing of its share.
pub fn hasItsShare(dispatch: *const Dispatch, entry: *const Entry) bool {
    const most = dispatch.share();
    if (dispatch.shakingBeside(entry.crowd.host) >= most) return true;
    return if (entry.crowd.site) |site| dispatch.shakingBeside(site) >= most * 2 else false;
}

fn shakingBeside(dispatch: *const Dispatch, count: u16) u32 {
    const counts = &dispatch.shaking_from.counts;
    const is_proven = count % 2 == 1;
    return if (is_proven) counts[count] else counts[count] + counts[count + 1];
}

/// Whether clients without a token have a quarter of the handshakes. Those with one go first then: whoever writes other
/// addresses on its packets has as many of them as it likes.
pub fn haveStrangersTheirShare(dispatch: *const Dispatch) bool {
    return dispatch.unproven - dispatch.waiting_unproven >= dispatch.share();
}

/// Whether an Initial packet is sealed with the keys of the id it goes to (RFC 9001 §5.2). Anybody can make those, so it
/// says nothing of who sent it, but whatever else looks like a first packet is told from one before it costs any memory.
/// The packet's bytes are as they came after.
fn isSealed(sealed: *const wire.packet.Sealed, version: wire.SpokenVersion) bool {
    var keys: cloak.tls.quic.Keys = undefined;
    keys.initInitial(Keyring.ciphersOf(version), .client, sealed.destination.slice()) catch |err| switch (err) {
        error.InvalidConnectionId => aegis.assert.never("an id has 20 bytes at most in both versions"),
    };
    defer keys.deinit();
    const first = &sealed.bytes[0];
    // A number has four bytes at most, and a sample behind them.
    const number_bytes = sealed.bytes[sealed.number_at..][0..4];
    const masked_first = first.*;
    const masked_number = number_bytes.*;
    const mask = keys.mask(sealed.sample());
    const unmasked = sealed.unmask(&mask);
    const number = wire.packet_number.restore(unmasked.number, null).int();
    const payload = keys.open(.{ .number = number, .header = unmasked.header, .sealed = unmasked.payload }) catch |err| switch (err) {
        error.AuthenticationFailed => return false,
    };
    // The same bytes under the same key and number: what comes out is what came in.
    keys.seal(.{ .number = number, .header = unmasked.header, .payload = payload, .tag = unmasked.payload[payload.len..][0..wire.packet.tag_len] });
    first.* = masked_first;
    number_bytes.* = masked_number;
    return true;
}

fn turnAway(dispatch: *Dispatch, now: Instant, arrival: *const Arrival, code: wire.Code, reason: []const u8, room: *Room) Route {
    if (!dispatch.allowance.take(now)) return dispatch.drop(.unanswered);
    return .{ .answer = dispatch.refuse(arrival, code, reason, room) };
}

/// The datagram that tells a client no: with a code, and words of which 128 bytes are kept.
pub fn refuse(dispatch: *Dispatch, arrival: *const Arrival, code: wire.Code, reason: []const u8, room: *Room) []const u8 {
    dispatch.counts.refused += 1;
    return answers.refusal(room, arrival.version, &arrival.source, &arrival.destination, code, reason);
}

/// The datagram that asks a client to come again and show that its address is its own. Null for one that did: it is asked
/// once.
pub fn retry(dispatch: *Dispatch, now: Instant, arrival: *const Arrival, room: *Room) ?[]const u8 {
    if (arrival.is_retried) return null;
    dispatch.counts.retried += 1;
    const source = name.make(dispatch.drawer(), dispatch.number);
    var bytes: [token.len]u8 = undefined;
    token.sealRetry(&bytes, &dispatch.keys, dispatch.drawer(), dispatch.date(now), .{ .address = &arrival.from, .version = arrival.version }, &source, &arrival.original);
    return answers.retry(room, &.{
        .version = arrival.version,
        .destination = arrival.source,
        .source = source,
        .token = &bytes,
        .unused = dispatch.drawer().int(u4),
    }, &arrival.original);
}

/// A token with which the client at `to` is believed the next time, once, where it begins in `version`: the one its
/// connection of now has come to (`Connection.version`, RFC 9369 §5).
pub fn addressToken(dispatch: *Dispatch, now: Instant, to: *const IpAddress, version: wire.SpokenVersion, out: *[token.len]u8) void {
    token.sealAddress(out, &dispatch.keys, dispatch.drawer(), dispatch.date(now), .{ .address = to, .version = version });
}

// Entries.

/// Why a client is not entered.
pub const AdmitError = Allocator.Error || error{
    /// Another endpoint of the port took the last place a moment ago, or was brought the same token. The client sends
    /// again, and is told then.
    Overtaken,
};

/// Enters a client that came. What it sends from here on is `entry`'s.
pub fn admit(dispatch: *Dispatch, gpa: Allocator, entry: *Entry, arrival: *const Arrival) AdmitError!void {
    aegis.assert.invariant(entry.stage == .absent, "a client is entered once");
    if (dispatch.common) |common| if (!common.enter(dispatch.limits.connections)) return error.Overtaken;
    errdefer if (dispatch.common) |common| common.leave();
    if (arrival.brought) |*mark| try dispatch.spend(gpa, mark, arrival.at);
    const is_new = try dispatch.table.put(gpa, &arrival.destination, entry);
    aegis.assert.invariant(is_new, "`route` found nobody with this id");
    entry.* = .{ .stage = .waiting, .is_proven = arrival.is_proven, .crowd = dispatch.crowdOf(&arrival.from, arrival.is_proven), .first = arrival.destination };
    dispatch.connections += 1;
    dispatch.waiting += 1;
    dispatch.waiting_from.add(entry.crowd);
    if (entry.is_proven) return;
    dispatch.unproven += 1;
    dispatch.waiting_unproven += 1;
}

/// A client waits no more.
fn endWait(dispatch: *Dispatch, entry: *const Entry) void {
    dispatch.waiting -= 1;
    dispatch.waiting_from.remove(entry.crowd);
    if (!entry.is_proven) dispatch.waiting_unproven -= 1;
}

/// Draws an id for the connection of `entry`, and enters it.
fn draw(dispatch: *Dispatch, gpa: Allocator, entry: *Entry) Allocator.Error!ConnectionId {
    aegis.assert.invariant(!entry.locals.isFull(), "a connection asks for no more ids than it may have");
    const id = while (true) {
        const drawn = name.make(dispatch.drawer(), dispatch.number);
        if (try dispatch.table.put(gpa, &drawn, entry)) break drawn;
    };
    entry.locals.append(id) catch aegis.assert.never("there was room for one more");
    return id;
}

/// Gives a connection its first id: a client that was admitted, or one this end begins.
pub fn assign(dispatch: *Dispatch, gpa: Allocator, entry: *Entry) Allocator.Error!ConnectionId {
    aegis.assert.invariant(entry.locals.len() == 0 and entry.stage != .shaking and entry.stage != .settled, "a connection has one first id");
    const id = try dispatch.draw(gpa, entry);
    if (entry.stage == .waiting) {
        if (!entry.is_taken) dispatch.take(entry);
        entry.stage = .shaking;
        dispatch.shaking += 1;
    } else {
        dispatch.connections += 1;
        // This end's own: no limit is meant for those.
        if (dispatch.common) |common| {
            const is_counted = common.enter(std.math.maxInt(u32));
            aegis.assert.invariant(is_counted, "no machine has so many");
        }
        entry.stage = .settled;
        entry.is_proven = true;
    }
    return id;
}

/// Gives a connection that has its first id one more, for its peer to go to another address with. It has the endpoint's
/// number as each of ours, so its packets come here too, and `resetToken` holds for it.
pub fn assignMore(dispatch: *Dispatch, gpa: Allocator, entry: *Entry) Allocator.Error!ConnectionId {
    aegis.assert.invariant(entry.locals.len() > 0, "a connection has its first id before others");
    return dispatch.draw(gpa, entry);
}

/// Takes one of its ids from a connection whose peer gave it up. What still comes to it is nobody's.
pub fn withdraw(dispatch: *Dispatch, entry: *Entry, id: *const ConnectionId) void {
    for (entry.locals.constItems(), 0..) |*local, i| {
        if (!local.eql(id)) continue;
        _ = entry.locals.remove(i) catch aegis.assert.never("its place was found just now");
        return dispatch.table.remove(id);
    }
}

/// A random id for a client's first packet (§7.2). It has another length than ours, so that no server that reads the
/// number of an endpoint in one of ours finds any in it.
pub fn drawFirst(dispatch: *Dispatch) ConnectionId {
    var bytes: [name.len + 4]u8 = undefined;
    dispatch.drawer().bytes(&bytes);
    return ConnectionId.init(&bytes) catch aegis.assert.never("twelve bytes are not too many");
}

/// The token of a stateless reset for one of our ids.
pub fn resetToken(dispatch: *const Dispatch, id: *const ConnectionId) wire.ResetToken {
    return dispatch.keys.resetToken(id);
}

/// The client's handshake goes on no more: it is confirmed, so its address is its own, or it came to nothing.
pub fn settle(dispatch: *Dispatch, entry: *Entry) void {
    if (entry.stage != .shaking) return;
    dispatch.prove(entry);
    dispatch.endShaking(entry);
    entry.stage = .settled;
}

fn endShaking(dispatch: *Dispatch, entry: *const Entry) void {
    dispatch.shaking -= 1;
    dispatch.shaking_from.remove(entry.crowd);
}

fn prove(dispatch: *Dispatch, entry: *Entry) void {
    if (!entry.is_proven) dispatch.unproven -= 1;
    entry.is_proven = true;
}

/// Says with which token the peer would end the entry's connection now. Null for none.
pub fn watch(dispatch: *Dispatch, gpa: Allocator, entry: *Entry, reset_token: ?wire.ResetToken) Allocator.Error!void {
    return dispatch.table.watch(gpa, entry, reset_token);
}

/// A task of the program's has the client: it waits no more, and counts among the handshakes of its address, though the
/// program may think about it for a while before `assign`. Whoever takes the next at the same moment knows of it so.
pub fn take(dispatch: *Dispatch, entry: *Entry) void {
    aegis.assert.invariant(entry.stage == .waiting and !entry.is_taken, "a client is taken once");
    dispatch.endWait(entry);
    dispatch.shaking_from.add(entry.crowd);
    entry.is_taken = true;
}

/// The connection is over, or the client was not taken. The entry can be used again.
pub fn forget(dispatch: *Dispatch, entry: *Entry) void {
    if (entry.stage == .absent) return;
    if (entry.stage == .waiting) {
        if (entry.is_taken) dispatch.shaking_from.remove(entry.crowd) else dispatch.endWait(entry);
    }
    if (entry.stage == .shaking) dispatch.endShaking(entry);
    dispatch.prove(entry);
    if (entry.first) |*first| dispatch.table.remove(first);
    for (entry.locals.constItems()) |*local| dispatch.table.remove(local);
    dispatch.table.unwatch(entry);
    dispatch.connections -= 1;
    if (dispatch.common) |common| common.leave();
    entry.* = .{};
}
