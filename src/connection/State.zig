//! A connection's parts, put together: what each needs of the others goes through here. `incoming` reads packets into
//! it, `outgoing` writes them from it, `timers` moves it on with time.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Acks = @import("Acks.zig");
const Recovery = @import("Recovery.zig");
const Rtt = @import("Rtt.zig");
const Keyring = @import("Keyring.zig");
const Handshaking = @import("Handshaking.zig");
const Streams = @import("Streams.zig");
const Datagrams = @import("Datagrams.zig");
const PeerIds = @import("PeerIds.zig");
const LocalIds = @import("LocalIds.zig");
const PacketSize = @import("PacketSize.zig");
const Lifetime = @import("Lifetime.zig");
const Path = @import("Path.zig");
const Fault = @import("Fault.zig");
const Event = @import("Event.zig").Event;
const Delivery = @import("Stream.zig").Delivery;
const options_file = @import("Options.zig");
const Options = options_file.Options;
const Settings = options_file.Settings;
const AddressToken = @import("AddressToken.zig");
const Trace = @import("../qlog/Trace.zig");
const measures = @import("../qlog/measures.zig");
const ending_of = @import("../qlog/ending.zig");
const Allocator = std.mem.Allocator;
const IpAddress = std.Io.net.IpAddress;
const Instant = time.Instant;
const Span = time.Span;
const Space = wire.packet_number.Space;
const ConnectionId = wire.ConnectionId;

/// The largest packet that is ever sent.
pub const max_packet = PacketSize.most;
/// What every path carries (RFC 9000 §14), and all that is sent before the handshake is confirmed or to try an address.
pub const least_packet = PacketSize.least;
/// How long this end holds an ACK back at most: the default of its parameters.
pub const ack_delay: Span = .literal("25ms");
/// How many packets that came before their keys are kept.
const max_too_soon = 8;
/// The largest of them that is kept: what a path carries. Whoever knows the id could fill the memory with larger ones.
const max_too_soon_len = 1500;
/// The longest token that is taken, a Retry's or one for a later connection: a hello has to fit beside it.
pub const max_token = 512;

/// The least bytes of the id a client's first packet goes to (RFC 9000 §7.2).
const min_destination = 8;

/// A way that has no answer after so many probe timeouts is taken for dead, where this end looks for another. A game's
/// packets go on all the while, so the probe timer, which counts from the last of them, would never say so.
const dead_timeouts = 3;
/// How long this end waits before it asks for another way again, where there was none.
const way_pause: Span = .literal("1s");

/// Where a packet came from that came from the peer's address too: one of the two is a copy that somebody sent on, and the
/// address the peer had is believed first. Until `until` nobody is followed to the other, but where that is proven and the
/// first has not answered by `answer_by`: the peer went there then, and the copy came from the address it left.
const Echo = struct { address: IpAddress, until: Instant, answer_by: Instant, has_answered: bool };

/// When a packet came: by the connection's time, which does not go back, and as the caller said, which is what the
/// application is told; from where, by which of this end's sockets, and in a datagram of how many bytes and with which ECN
/// mark.
pub const Arrival = struct { at: Instant, told: Instant, from: IpAddress, via: u8, len: usize, mark: wire.Mark };

/// A packet that came before the keys for it.
const TooSoon = struct { bytes: []u8, arrival: Arrival };

/// How `finish` was called.
pub const Finishing = struct {
    cause: wire.frame.ConnectionClose.Cause,
    until: Instant,
    reason: aegis.bounded.Array(u8, Lifetime.max_reason) = .init,
};

/// What the application is to hear besides what `Streams` has to tell.
const News = struct {
    early: ?Event.Early = null,
    connected: bool = false,
    confirmed: bool = false,
    token: bool = false,
    datagrams: bool = false,
    moved: ?Event.Moved = null,
    stayed: bool = false,
    is_end_told: bool = false,
};

gpa: Allocator,
role: wire.Role,
/// The time of the call that is served.
now: Instant,
/// The connection's own time and the calendar's, taken together.
started: Instant,
wall: std.Io.Timestamp,
random: aegis.Secret(std.Random.DefaultCsprng),
keyring: Keyring = .{},
handshaking: Handshaking,
acks: std.enums.EnumArray(Space, Acks) = .initFill(.{}),
recovery: Recovery,
streams: Streams,
datagrams: Datagrams,
/// The ids the peer gave, and those this end gave.
ids: PeerIds,
local_ids: LocalIds,
lifetime: Lifetime,
/// Where the peer is sent to.
path: Path,
/// Where the peer was last proven to be, while it is not proven to be where it sends from now.
kept: ?Path = null,
/// Another path of late: one the peer left or this end did, or one that is only tried, by the peer or by this end.
tried: ?Path = null,
/// Why this end, a client, tries the way in `tried`. Null where it does not.
trial: ?Trial = null,
/// From when an answer by the path in use is owed: the first packet that asks for an ACK went since the last ACK that came
/// there. Null where none is.
unanswered_since: ?Instant = null,
/// The address the server prefers, of the family of the one in use, until this end has gone there or found nobody. Null where
/// there is none, or the settings leave it.
offer: ?IpAddress = null,
/// Whether this end went there.
has_taken_offer: bool = false,
/// What a server's sockets can do: the one the client came by, and that of the address it prefers. Null where it has none.
home_way: Path.Way,
preferred_way: ?Path.Way = null,
/// Whether this end is to look for another way where none comes, and no sooner than when.
roams: bool,
/// Whether it goes to the address its server prefers.
goes_to_preferred: bool,
way_from: Instant = .epoch,
/// The number of the packet that brought the peer to where it is.
moved_by: ?u62 = null,
echo: ?Echo = null,
/// This end's id of the handshake: the first of `local_ids`.
local_id: ConnectionId,
/// Where the client sent its first packet.
original: ConnectionId,
/// The source of the Retry there was.
retry: ?ConnectionId = null,
/// The source of the peer's first packet: the only one from there on.
peer_source: ?ConnectionId = null,
/// What a client's Initial packets bring: an earlier connection's token, or a Retry's in its place. Once the handshake is
/// done, what the server gave for the next connection.
token: aegis.bounded.Array(u8, max_token) = .init,
has_new_token: bool = false,
/// What a server gives its client for the next connection.
address_token: AddressToken = .{},
too_soon: aegis.bounded.Array(TooSoon, max_too_soon) = .init,
/// The peer's parameters, once it is who it says.
agreed: ?wire.Parameters = null,
is_confirmed: bool = false,
/// Whether the server has shown that it knows this end's address (RFC 9002 §6.2.2.1). For a server always.
is_seen: bool,
handshake_done: ?Delivery = null,
is_ping_due: bool = false,
/// Packets that came and could not be read, each dropped.
unreadable: u64 = 0,
/// Whether the next packet is to fill its datagram.
is_full_wanted: bool = false,
is_update_wanted: bool = false,
/// When the pacer lets the next packet go. Null where it does not hold one back.
paced_at: ?Instant = null,
/// Whether streams go before datagrams as urgent in the next packet.
is_streams_turn: bool = false,
finishing: ?Finishing = null,
/// The type of the frame at fault.
fault_frame: wire.frame.Type = .padding,
max_datagram_frame_size: u16,
news: News = .{},
trace: ?*Trace = null,

const State = @This();

/// Makes a connection's state in place.
pub fn init(state: *State, gpa: Allocator, now: Instant, options: *const Options) Handshaking.InitError!void {
    const settings: *const Settings = switch (options.*) {
        inline else => |*given| &given.settings,
    };
    var claimed = settings.qlog;
    if (claimed) |trace| if (!trace.claim(options.* == .client and options.client.after_negotiation != null)) return error.InvalidOptions;
    errdefer if (claimed) |trace| trace.giveBack();
    const role = std.meta.activeTag(options.*);
    const local_id = if (options.* == .client) options.client.local_id else options.server.local_id;
    const way: Path.Way = .{ .packet_ceiling = settings.packet_ceiling, .marks = settings.marks };
    if (options.* == .client and options.client.destination.len() < min_destination) return error.InvalidOptions;
    if (options.* == .client and options.client.token.len > max_token) return error.InvalidOptions;
    const preferred = if (options.* == .server) options.server.preferred else null;
    if (preferred) |*other| {
        const len = other.told.connection_id.len();
        if (other.way.number == way.number or len == 0 or len != local_id.len()) return error.InvalidOptions;
    }
    state.* = .{
        .gpa = gpa,
        .role = role,
        .now = now,
        .started = now,
        .wall = settings.wall,
        .random = .init(.init(settings.seed)),
        .handshaking = undefined,
        .recovery = undefined,
        .keyring = .{ .trace = settings.qlog },
        .trace = settings.qlog,
        .streams = .init(role, settings.streams, now),
        .datagrams = .{ .limits = settings.datagrams },
        .ids = .init(if (options.* == .client) options.client.destination else .empty),
        .local_ids = .init(local_id),
        .lifetime = .init(now, settings.idle, settings.keep_alive),
        .path = switch (options.*) {
            .client => |*client| .{ .address = client.address, .way = way, .is_validated = true, .is_measured = true },
            .server => |*server| .{ .address = server.address, .way = way, .is_validated = server.is_address_validated, .is_measured = true },
        },
        .local_id = local_id,
        .original = if (options.* == .client) options.client.destination else options.server.original_destination,
        .retry = if (options.* == .client) null else options.server.retry_source,
        .is_seen = role == .server,
        .home_way = way,
        .preferred_way = if (preferred) |*other| other.way else null,
        .roams = settings.roams,
        .goes_to_preferred = settings.goes_to_preferred,
        .max_datagram_frame_size = settings.max_datagram_frame_size,
    };
    if (options.* == .client) state.token.appendSlice(options.client.token) catch aegis.assert.never("its length was checked");
    if (preferred) |*other| state.local_ids.addInHandshake(&other.told.connection_id, &other.told.reset_token);
    state.lifetime.kept_for = settings.keep_alive_for;
    state.recovery = .init(now, state.random.exposeMut().random());
    state.recovery.choose(now, settings.controller);
    state.recovery.trace = settings.qlog;
    state.streams.trace = settings.qlog;
    if (settings.marks) state.recovery.marks.phase = .testing;
    const versions: Handshaking.Versions = switch (options.*) {
        .client => |*client| .{
            .own = settings.versions,
            .original = client.after_negotiation orelse if (settings.versions.len > 0) settings.versions.items[0] else return error.InvalidOptions,
            .is_second = client.after_negotiation != null,
        },
        .server => |*server| .{ .own = settings.versions, .original = server.version },
    };
    var parameters = state.describe(settings, if (options.* == .client) null else options.server.reset_token);
    parameters.version_information = .{ .chosen = versions.original.number(), .available = settings.versions };
    if (preferred) |*other| parameters.preferred_address = other.told;
    const terms: Handshaking.Terms = switch (options.*) {
        .client => |*client| .{ .client = .{ .tls = client.tls, .early = client.early } },
        .server => |*server| .{ .server = .{ .tls = server.tls, .tickets_v2 = server.tickets_v2, .early = server.early, .is_proven = server.is_address_validated } },
    };
    state.handshaking.init(gpa, terms, &versions, &parameters) catch |err| {
        state.random.deinit();
        return err;
    };
    if (claimed) |trace| {
        claimed = null;
        trace.begin(&.{
            .role = role,
            .now = now,
            .wall = settings.wall,
            .versions = settings.versions,
            .version = versions.original,
            .original = &state.original,
            .local_id = &state.local_id,
            .remote = .{ .address = &state.path.address, .via = state.path.way.number },
        });
        trace.parametersSet(role, &parameters);
        measures.begin(trace, &state.recovery);
    }
    state.keyring.installInitial(role, versions.original, state.firstId());
    // The client's hello is ready before anything comes.
    if (role == .server) return;
    state.drive() catch |err| switch (err) {
        error.OutOfMemory => {
            state.deinit();
            return error.OutOfMemory;
        },
        else => state.fail(err),
    };
}

pub fn deinit(state: *State) void {
    const gpa = state.gpa;
    for (state.too_soon.constItems()) |kept| gpa.free(kept.bytes);
    state.datagrams.deinit(gpa);
    state.streams.deinit(gpa);
    state.recovery.deinit(gpa);
    state.handshaking.deinit(gpa);
    state.keyring.deinit();
    if (state.trace) |trace| trace.end();
    state.random.deinit();
    state.* = undefined;
}

/// Lets go of the trace for the attempt that comes after this one, in a version the server speaks.
pub fn passTrace(state: *State) void {
    const trace = state.trace orelse return;
    trace.pass();
    state.trace = null;
    state.keyring.trace = null;
    state.recovery.trace = null;
    state.streams.trace = null;
}

/// Where the client sends until it hears from the server. One that answers a Retry sends to the id the Retry gave, and both
/// make the keys of Initial packets from that.
pub fn firstId(state: *const State) *const ConnectionId {
    return if (state.retry) |*retry| retry else &state.original;
}

/// This end's transport parameters.
fn describe(state: *const State, settings: *const Settings, reset_token: ?wire.ResetToken) wire.Parameters {
    const is_server = state.role == .server;
    var parameters: wire.Parameters = .{
        .original_destination_connection_id = if (is_server) state.original else null,
        .initial_source_connection_id = state.local_id,
        .retry_source_connection_id = if (is_server) state.retry else null,
        .stateless_reset_token = reset_token,
        .disable_active_migration = settings.pins_peer,
        .active_connection_id_limit = .literal(PeerIds.max_ids),
        .max_datagram_frame_size = settings.max_datagram_frame_size,
    };
    if (settings.idle) |idle| parameters.max_idle_timeout = idle.convertClamped(.millisecond, u64, .up);
    state.streams.describe(&parameters);
    return parameters;
}

// Time.

pub fn probeTimeout(state: *const State) Span {
    return state.recovery.rtt.probeTimeout().saturatingAdd(state.peerDelay());
}

/// How long the peer may hold an ACK back. Before the handshake is confirmed nothing is held back.
pub fn peerDelay(state: *const State) Span {
    const agreed = if (state.agreed) |*parameters| parameters else return time.zero;
    return time.Span.literal("1ms").saturatingMul(agreed.max_ack_delay.widen(i64));
}

/// `held` is what streams leave to datagrams, which only an ACK asks about: `spare`, or 0.
pub fn situation(state: *const State, held: u64) Recovery.Situation {
    return .{
        .peer_delay = state.peerDelay(),
        .is_confirmed = state.is_confirmed,
        .is_validated = state.is_seen,
        .is_held = state.isHeld(),
        .has_handshake_keys = state.keyring.canWrite(.handshake),
        .is_early = state.keyring.sealsEarly(),
        .spare = held,
    };
}

/// What streams leave of the window for datagrams, half of it at most.
pub fn spare(state: *const State) u64 {
    return @min(state.datagrams.spare(state.now, state.recovery.rtt.smoothed), state.recovery.congestion.window / 2);
}

/// Whether only a PING for keep-alive brings an answer, and one is wanted: nothing is in flight, and what the connection is
/// kept for is there.
pub fn isQuiet(state: *const State) bool {
    if (!state.is_confirmed or state.recovery.in_flight != 0) return false;
    return state.lifetime.kept_for == .connection or state.streams.two_way > 0;
}

/// Whether the connection has been quiet for so long that a PING is due.
pub fn isKeepAliveDue(state: *const State) bool {
    return state.isQuiet() and state.lifetime.isKeepAliveDue(state.now);
}

// Endings.

/// Closes the connection for something that went wrong.
pub fn fail(state: *State, err: Fault.Error) void {
    state.lifetime.close(state.now, .{ .fault = err }, "", state.probeTimeout());
    state.endDatagrams();
}

/// Closes the connection for the application.
pub fn close(state: *State, ending: Lifetime.Ending, reason: []const u8) void {
    state.lifetime.close(state.now, ending, reason, state.probeTimeout());
    state.endDatagrams();
}

/// The connection is over for datagrams: those that wait are dropped, and of those on their way nobody will hear. Each
/// that has a number is told of, so that whoever keeps something for it can let go.
pub fn endDatagrams(state: *State) void {
    if (state.trace) |trace| ending_of.note(trace, &state.lifetime, state.handshaking.alert());
    state.datagrams.dropAll(state.now);
    const sent = &state.recovery.spaces.getPtr(.application).sent;
    var packets = sent.walk(0);
    while (packets.next()) |packet| {
        for (0..packet.record_count) |i| {
            const record = sent.record(packet, @intCast(i)); // safe: below a u32
            if (record == .datagram) state.datagrams.tell(record.datagram, .lost, state.now, packet.at);
        }
    }
    // Nothing is sent anew any more, so what else was in flight says nothing either.
    state.recovery.discard(state.gpa, state.now, .application);
}

/// Closes once `finish` has nothing left to wait for.
pub fn settleFinish(state: *State) void {
    const finishing = if (state.finishing) |*finishing| finishing else return;
    if (!state.lifetime.isAlive()) return;
    if (state.streams.unfinished == 0 and !state.datagrams.isWaiting()) return state.close(.{ .here = finishing.cause }, finishing.reason.constItems());
    if (time.isDue(finishing.until, state.now)) state.close(.unfinished, "");
}

// Where the peer is (RFC 9000 §9).

/// Whether nothing can go before the peer sends more. The handshake's datagrams are full ones.
pub fn isHeld(state: *const State) bool {
    return state.path.budget() < @as(u64, if (state.is_confirmed) Path.least_datagram else least_packet);
}

/// Whether a datagram from `from` to this end's socket `via` is looked at. A server stays where it is, so what comes from
/// elsewhere, or by a way this client does not use, is nobody's; and so does a client until the handshake is confirmed.
pub fn isFollowed(state: *State, from: *const IpAddress, via: u8) bool {
    return state.pathAt(from, via) != null or (state.role == .server and state.is_confirmed);
}

/// What is kept of an address, as it is reached by this end's socket `via`. Lent until the next of these calls.
pub fn pathAt(state: *State, address: *const IpAddress, via: u8) ?*Path {
    if (state.path.isAt(address, via)) return &state.path;
    if (state.kept) |*kept| if (kept.isAt(address, via)) return kept;
    if (state.tried) |*tried| if (tried.isAt(address, via)) return tried;
    return null;
}

/// A 1-RTT packet that opened came from there, to the id of this end's numbered `local`. It runs to its datagram's end, so
/// there is one, and its bytes are counted once: those from the peer's own address were before.
pub fn cameFrom(state: *State, arrival: *const Arrival, local: LocalIds.Number) Fault.Error!void {
    if (state.pathAt(&arrival.from, arrival.via) == null) {
        try state.remember(.{ .address = arrival.from, .way = state.wayBy(arrival.via), .peer_id = state.idFor(local) });
    }
    const path = state.pathAt(&arrival.from, arrival.via) orelse aegis.assert.never("it was entered just now");
    if (path != &state.path) path.received +|= arrival.len;
    path.heard_at = state.now;
    path.challenged = 0;
    path.local_id = local;
}

/// What a server's socket can do. A client looks at nothing that comes by one it has no path for.
fn wayBy(state: *const State, via: u8) Path.Way {
    const preferred = state.preferred_way orelse return state.home_way;
    return if (preferred.number == via) preferred else state.home_way;
}

/// Whether what comes by a socket is this connection's though no path goes by it now: a server waits at the address it
/// prefers for its client to come.
pub fn isReachedBy(state: *const State, number: u8) bool {
    const preferred = state.preferred_way orelse return false;
    return preferred.number == number and state.lifetime.isAlive();
}

/// The id to send to on a new path. A peer that sends to an id of this end's it uses nowhere else is not to be told by an
/// old id of its own, and is sent nothing until it gave one more (§9.5). One that goes on with the same did not mean to
/// move, or somebody else sends its packets on: it is sent to as before, and that uses up no id.
fn idFor(state: *State, local: LocalIds.Number) ?PeerIds.Number {
    for ([_]?*const Path{ &state.path, ofOptional(&state.kept), ofOptional(&state.tried) }) |other| {
        const path = other orelse continue;
        if (path.local_id == local and path.peer_id != null) return path.peer_id;
    }
    return state.ids.take();
}

fn ofOptional(path: *const ?Path) ?*const Path {
    return if (path.*) |*there| there else null;
}

/// Remembers another address besides, or none, in the place of the one before.
fn remember(state: *State, path: ?Path) Fault.Error!void {
    const before = state.tried;
    state.tried = path;
    if (before) |*gone| try state.letGo(gone);
}

/// A path is forgotten. Its id is given up where no other has it.
fn letGo(state: *State, gone: *const Path) Fault.Error!void {
    const sequence = gone.peer_id orelse return;
    for ([_]?*const Path{ &state.path, ofOptional(&state.kept), ofOptional(&state.tried) }) |other| {
        const path = other orelse continue;
        if (path.peer_id == sequence) return;
    }
    // The peer may have taken it back.
    if (state.ids.has(sequence)) try state.ids.giveUp(sequence);
}

/// Takes a NEW_CONNECTION_ID frame. Where it takes ids back, the paths that had them get others; so do those that had none.
pub fn takeId(state: *State, new: *const wire.frame.NewConnectionId) Fault.Error!void {
    try state.ids.add(new);
    // Something is always sent to the peer's own address. Where it left too few ids for all, that goes on with one of
    // another path's.
    if (!state.hasId(&state.path)) state.path.peer_id = state.ids.take() orelse state.ids.first();
    if (state.kept) |*kept| if (!state.hasId(kept)) {
        kept.peer_id = state.ids.take() orelse state.path.peer_id;
    };
    if (state.tried) |*tried| if (!state.hasId(tried)) {
        tried.peer_id = state.ids.take();
    };
}

fn hasId(state: *const State, path: *const Path) bool {
    return state.ids.has(path.peer_id orelse return false);
}

/// The id the peer is sent to by where it is.
pub fn peerId(state: *const State) *const ConnectionId {
    return state.ids.get(state.path.peer_id orelse aegis.assert.never("the path in use has an id"));
}

/// The token of the stateless reset that goes with it.
pub fn peerToken(state: *const State) ?wire.ResetToken {
    return state.ids.tokenOf(state.path.peer_id orelse aegis.assert.never("the path in use has an id"));
}

/// A packet that is more than a probe, and the newest there is, came from another address: the peer is there now. It is
/// sent to there at once, within three times what came, and asked whether it is there; so is the address it left, as
/// somebody else may have sent the packet on (§9.3.3). An address a copy may have come from is held to more: `Echo`. What was seen of an address of late holds: one that is proven is
/// not asked again (§9.3), and one that is not goes on from the bytes that came and went.
///
/// A client goes where it chose to: a server that answers by a way the client only tries does not carry it there. A server's
/// client may go over to the address the server prefers. Nothing but answers goes from there before the client has proven
/// that it is behind it, and once it has, nobody takes this end back (§9.6.2).
pub fn move(state: *State, arrival: *const Arrival, number: u62) Fault.Error!void {
    const to = &arrival.from;
    if (state.role == .client or state.path.isAt(to, arrival.via)) return;
    if (state.preferred_way) |*preferred| if (state.path.way.number == preferred.number and arrival.via != preferred.number) return;
    if (state.isEcho(arrival)) return;
    if (state.kept) |*kept| if (kept.isAt(to, arrival.via)) return state.goBack();
    // Its place was taken where the packet also proved another address. The next one moves the peer then.
    var next = if (state.tried) |tried| (if (tried.isAt(to, arrival.via)) tried else return) else return;
    // The peer has to give an id for it first (§9.5).
    if (next.peer_id == null) return;
    next.is_measured = state.isMeasured(to, arrival.via);
    if (next.is_validated) return state.changeOver(&next);
    if (next.way.number != state.path.way.number) return state.askBack(&state.tried.?);
    const left = state.path;
    state.tried = null;
    // The new way is most likely about as long as the last, and given up no sooner than one nothing is known of (§8.2.4).
    const wait = state.recovery.rtt.probeTimeout();
    const until = state.now.saturatingAdd(state.patience());
    if (state.kept == null) {
        state.kept = state.path;
        state.kept.?.ask(state.now, wait, until);
    }
    state.path = next;
    if (state.trace) |trace| trace.migrated(.migration_started, .{ .address = &state.path.address, .via = state.path.way.number });
    state.path.ask(state.now, wait, until);
    state.moved_by = number;
    if (next.is_measured) state.recovery.comeBack() else state.recovery.goAside(state.now);
    // One that was not proven is forgotten.
    try state.letGo(&left);
}

/// Whether a packet comes from where a copy is taken to have come from.
fn isEcho(state: *const State, arrival: *const Arrival) bool {
    const echo = if (state.echo) |*echo| echo else return false;
    if (!echo.address.eql(&arrival.from) or time.isDue(echo.until, state.now)) return false;
    if (echo.has_answered or !time.isDue(echo.answer_by, state.now)) return true;
    const tried = if (state.tried) |*tried| tried else return true;
    return !tried.is_validated or !tried.isAt(&arrival.from, arrival.via);
}

/// The connection goes by a path that was proven while it went by another.
fn changeOver(state: *State, next: *const Path) Fault.Error!void {
    const left = state.path;
    // Where another is kept the address in use was never proven, and is forgotten.
    state.tried = state.kept orelse left;
    state.kept = null;
    const before = &state.tried.?;
    before.check = null;
    // Somebody between the two may have sent on the challenge and its answer. The address the client left is asked: were it
    // still there, its answer would bring this end back (§9.3.3). One that went there on purpose by itself need not ask.
    if (state.role == .server and !next.is_measured) before.ask(state.now, state.recovery.rtt.probeTimeout(), state.now.saturatingAdd(state.patience()));
    state.path = next.*;
    state.moved_by = null;
    state.echo = null;
    state.noteMove(before);
    if (state.trace) |trace| trace.migrated(.migration_complete, .{ .address = &state.path.address, .via = state.path.way.number });
    state.beginAnew();
    try state.letGo(&left);
}

/// Has the application hear that the connection goes another way than by `before`.
fn noteMove(state: *State, before: *const Path) void {
    const from: Event.Place = if (state.news.moved) |moved| moved.from else .{ .address = before.address, .via = before.way.number };
    const is_back = state.path.isAt(&from.address, from.via);
    state.news.moved = if (is_back) null else .{ .from = from, .to = .{ .address = state.path.address, .via = state.path.way.number } };
}

/// The address in use is proven. Where nothing is known of the way there, it is measured from here on. One that shares the
/// window with another address goes on with it: going back and forth between them gives nobody a second one.
fn beginAnew(state: *State) void {
    if (state.path.is_measured) return state.recovery.comeBack();
    state.path.is_measured = true;
    state.unanswered_since = null;
    state.recovery.reroute(state.now, state.path.trip, state.path.way.marks);
    state.allowSize();
}

/// How large packets may become on the way to the peer's address: what the settings, the peer (RFC 9000 §18.2) and the
/// headers of its kind of address leave.
fn allowSize(state: *State) void {
    const agreed = if (state.agreed) |*parameters| parameters else return;
    const of_address: u16 = switch (state.path.address) {
        .ip4 => PacketSize.most,
        .ip6 => PacketSize.most_over_ip6,
    };
    const of_peer = agreed.max_udp_payload_size.widen(u64);
    state.recovery.size.allow(@intCast(@min(state.path.way.packet_ceiling, of_address, of_peer))); // safe: at most a u16
}

/// Whether what is known of the way holds for an address, as it is reached by this end's socket `via`: it is known there, or
/// at another port of the same machine.
fn isMeasured(state: *const State, address: *const IpAddress, via: u8) bool {
    for ([_]?*const Path{ &state.path, ofOptional(&state.kept), ofOptional(&state.tried) }) |other| {
        const path = other orelse continue;
        if (path.is_measured and path.way.number == via and Path.isSameHost(&path.address, address)) return true;
    }
    return false;
}

/// How long an address may take to prove itself (§8.2.4), and how long one is remembered that nothing comes from.
fn patience(state: *const State) Span {
    const unknown: Rtt = .{};
    return time.longer(state.recovery.rtt.probeTimeout(), unknown.probeTimeout()).saturatingMul(3);
}

/// The peer is where it was, or is not where it seemed to have gone. What came and went there, and what it was asked, is
/// remembered: its answer may be on its way.
fn goBack(state: *State) void {
    if (state.trace) |trace| trace.migrated(.migration_abandoned, .{ .address = &state.path.address, .via = state.path.way.number });
    state.path.rest();
    state.tried = state.path;
    state.path = state.kept orelse aegis.assert.never("an address that is not proven is used only while another is kept");
    state.kept = null;
    state.path.check = null;
    state.moved_by = null;
    state.recovery.comeBack();
}

/// A packet came a second time. Where it is the one the peer seemed to have moved with, and comes from the address it had,
/// one of the two is a copy: no way through the network gives one packet two senders. Which of them is not known yet, so
/// the peer is sent to where it was, and both addresses are asked (§9.3.3). Where the one it had answers, or the other does
/// not, nobody is followed to the other for a while; not for good, as the peer may go there yet.
pub fn heardTwice(state: *State, number: u62, arrival: *const Arrival) void {
    const kept = if (state.kept) |*kept| kept else return;
    if (state.moved_by != number or !kept.isAt(&arrival.from, arrival.via)) return;
    const wait = time.longer(state.recovery.rtt.probeTimeout(), Path.least_wait);
    const until = state.now.saturatingAdd(state.patience());
    state.echo = .{
        .address = state.path.address,
        .until = until,
        // Two challenges go in that time, and an answer to the second comes.
        .answer_by = state.now.saturatingAdd(wait.saturatingMul(2)),
        // It was asked as the peer seemed to leave it, and is asked no more once it answered.
        .has_answered = kept.check == null,
    };
    const of_kept = kept.check;
    const of_other = state.path.check;
    state.goBack();
    state.path.check = of_kept;
    state.tried.?.check = of_other;
}

/// Takes a PATH_RESPONSE. It proves the address its challenge went to, whichever it comes from (§8.2.3), and also one the
/// peer has left since.
pub fn heardResponse(state: *State, data: *const Path.Data) Fault.Error!void {
    if (state.kept) |*kept| {
        if (kept.hear(state.now, data) != .nothing) kept.check = null;
    }
    if (state.tried) |*tried| {
        if (tried.hear(state.now, data) != .nothing) {
            tried.check = null;
            tried.is_validated = true;
            if (state.trial) |trial| return state.endTrial(trial);
        }
    }
    const shown = state.path.hear(state.now, data);
    if (shown == .nothing) return;
    state.path.check = null;
    // The address the peer had when a copy came answers, or it is proven at another since.
    if (!state.path.is_validated) state.echo = null else if (state.echo) |*echo| echo.has_answered = true;
    state.path.is_validated = true;
    state.moved_by = null;
    if (state.kept) |kept| {
        var left = kept;
        left.check = null;
        state.kept = null;
        try state.remember(left);
        state.noteMove(&left);
        if (state.trace) |trace| trace.migrated(.migration_complete, .{ .address = &state.path.address, .via = state.path.way.number });
    }
    // Before the round trip that was known is forgotten.
    const wait = state.recovery.rtt.probeTimeout();
    state.beginAnew();
    // Now a full datagram may go, and shows whether the path carries it.
    if (shown == .is_there) state.path.ask(state.now, wait, state.now.saturatingAdd(state.patience()));
}

/// When `expirePaths` has something to do, or a challenge is to go.
pub fn pathDeadline(state: *const State) ?Instant {
    var first = state.path.deadline();
    if (state.kept) |*kept| first = time.earliest(first, kept.deadline());
    if (state.tried) |*tried| {
        first = time.earliest(first, tried.deadline());
        if (state.trial == null) first = time.earliest(first, tried.heard_at.saturatingAdd(state.patience()));
    }
    return time.earliest(first, state.wayAt());
}

/// Ends the asking whose time is over. A peer that is not where it seemed to be is sent to where it was.
pub fn expirePaths(state: *State) Fault.Error!void {
    if (state.tried) |*tried| if (tried.check) |*check| {
        if (time.isDue(check.until, state.now)) {
            tried.check = null;
            if (state.trial != null) try state.goOnTrying(tried);
        }
    };
    if (state.trial == null) if (state.tried) |*tried| {
        if (time.isDue(tried.heard_at.saturatingAdd(state.patience()), state.now)) try state.remember(null);
    };
    if (state.kept) |*kept| if (kept.check) |*check| {
        if (time.isDue(check.until, state.now)) kept.check = null;
    };
    const check = if (state.path.check) |*check| check else return;
    if (!time.isDue(check.until, state.now)) return;
    state.path.check = null;
    if (!state.path.is_validated) state.goBack();
}

// Where this end goes (RFC 9000 §9.2). A client alone does.

/// Why a way is tried.
pub const Trial = enum {
    /// The application asked for it: the connection goes over as soon as it is proven.
    asked,
    /// The way in use has no answer: the connection goes over unless it has one by then.
    silent,
    /// Private: the server prefers another address. Nobody asked for it, so nobody is told where it comes to nothing.
    offered,
};

pub const MoveError = error{
    /// A server stays where it is: its clients would drop what comes from elsewhere (§9).
    NotClient,
    /// The handshake goes on: until it is confirmed nobody moves (§9).
    NotConfirmed,
    /// The server asked its clients not to go elsewhere (§18.2).
    MigrationDisabled,
    /// The server gave no id that was not seen on the way in use, so that whoever watches both would know that they are one
    /// client's (§9.5). It may give one later: each that was given up has another in its place.
    NoConnectionId,
    /// The connection is over.
    ConnectionClosed,
};

/// Why this end may not go another way now. Null where it may.
fn hindrance(state: *const State) ?MoveError {
    if (state.role == .server) return error.NotClient;
    if (!state.lifetime.isAlive()) return error.ConnectionClosed;
    const agreed = if (state.agreed) |*parameters| parameters else return error.NotConfirmed;
    if (!state.is_confirmed) return error.NotConfirmed;
    // It speaks of the address the client was given, not of the one the server prefers (§18.2).
    if (agreed.disable_active_migration and !state.has_taken_offer) return error.MigrationDisabled;
    if (state.ids.areEmpty() or !state.ids.hasSpare()) return error.NoConnectionId;
    return null;
}

/// Tries the way to the peer by another socket of this end's, with an id that was used on no other (§9.5). Everything goes
/// on by the way in use until an answer came by the new one. One that was tried before is given up.
pub fn tryWay(state: *State, way: *const Path.Way, why: Trial) (MoveError || Fault.Error)!void {
    if (state.hindrance()) |err| return err;
    aegis.assert.invariant(way.number != state.path.way.number, "a connection goes over to another socket than it uses");
    aegis.assert.invariant(why != .offered, "the address the server prefers is tried by the socket in use");
    const peer_id = state.ids.take() orelse aegis.assert.never("there is a spare one");
    // The peer is known to be there, and the server is the one that has to be careful how much it sends.
    var path: Path = .{ .address = state.path.address, .way = way.*, .peer_id = peer_id, .is_validated = true, .heard_at = state.now };
    path.ask(state.now, state.recovery.rtt.probeTimeout(), state.now.saturatingAdd(state.patience()));
    state.trial = why;
    try state.remember(path);
}

/// Tries the address the server prefers, by the socket in use and with an id that was used on no other path (§9.6.1). It
/// waits while another path is tried or was left just now, so a client that changes its network before goes there after.
pub fn takeOffer(state: *State) Fault.Error!void {
    const address = if (state.offer) |*address| address else return;
    if (!state.is_confirmed or state.tried != null or state.isSilent()) return;
    const peer_id = state.ids.take() orelse return;
    var path: Path = .{ .address = address.*, .way = state.path.way, .peer_id = peer_id, .is_validated = true, .heard_at = state.now };
    path.is_measured = state.isMeasured(address, path.way.number);
    path.ask(state.now, state.recovery.rtt.probeTimeout(), state.now.saturatingAdd(state.patience()));
    state.trial = .offered;
    try state.remember(path);
}

/// The way that is tried is proven: the server's answer came by it.
fn endTrial(state: *State, why: Trial) Fault.Error!void {
    state.trial = null;
    // The other had an answer after all: what is known of it is worth more than a new one.
    if (why == .silent and !state.isSilent()) return state.remember(null);
    const next = state.tried orelse aegis.assert.never("a trial has its path");
    if (why == .offered) {
        state.offer = null;
        state.has_taken_offer = true;
    }
    try state.changeOver(&next);
    // The server follows a packet that is more than a probe (§9.2).
    state.is_ping_due = true;
}

/// The time of a trial is over without an answer. While the way in use has none either there is nothing better to do than
/// to go on, from the same socket and with the same id.
fn goOnTrying(state: *State, tried: *Path) Fault.Error!void {
    if (state.trial == .offered) {
        // Without a network it says nothing of the address.
        if (!state.isSilent()) state.offer = null;
        state.trial = null;
        return state.remember(null);
    }
    if (state.isSilent()) return tried.ask(state.now, state.recovery.rtt.probeTimeout(), state.now.saturatingAdd(state.patience()));
    if (state.trial == .asked) state.news.stayed = true;
    state.trial = null;
    return state.remember(null);
}

/// A packet that asks for an ACK went by the path in use.
pub fn asked(state: *State) void {
    state.lifetime.asked(state.now);
    if (state.is_confirmed and state.unanswered_since == null) state.unanswered_since = state.now;
}

/// An ACK of a packet nobody had acknowledged came by the path in use.
pub fn answered(state: *State) void {
    const has_more = state.recovery.spaces.getPtrConst(.application).eliciting > 0;
    state.unanswered_since = if (has_more) state.now else null;
}

/// When the path in use is taken for dead if no answer comes before. Null where none is owed.
fn silentAt(state: *const State) ?Instant {
    const since = state.unanswered_since orelse return null;
    return since.saturatingAdd(state.probeTimeout().saturatingMul(dead_timeouts));
}

fn isSilent(state: *const State) bool {
    return time.isPast(state.silentAt(), state.now);
}

/// When this end is to be given another way, as far as is known now. Null: it needs none, cannot use one, or tries one. What
/// the server prefers is no such: a network that goes away takes that with it.
fn wayAt(state: *const State) ?Instant {
    if (!state.roams) return null;
    if (state.trial) |trial| if (trial != .offered) return null;
    const silent_at = state.silentAt() orelse return null;
    if (state.hindrance() != null) return null;
    return if (silent_at.compare(state.way_from) == .lt) state.way_from else silent_at;
}

pub fn wantsWay(state: *const State) bool {
    return state.lifetime.isAlive() and time.isPast(state.wayAt(), state.now);
}

/// There is none to be had now.
pub fn noWay(state: *State) void {
    state.way_from = state.now.saturatingAdd(way_pause);
}

/// The peer tries a way: it is asked back, so that both know when the peer goes there, and nothing waits then. A copy that
/// somebody else sent on is not asked: it came to the id of the path in use.
pub fn askBack(state: *State, path: *Path) void {
    if (state.role == .client or path == &state.path or path.is_validated or path.peer_id == null) return;
    if (path.local_id == state.path.local_id) return;
    path.ask(state.now, state.recovery.rtt.probeTimeout(), state.now.saturatingAdd(state.patience()));
}

// The handshake.

/// Goes on with the handshake, and with the connection where that is done.
pub fn drive(state: *State) Fault.Error!void {
    const expected: Handshaking.Expected = .{ .source = state.peer_source orelse .empty, .original = state.original, .retry = state.retry };
    const passed = time.between(state.started, state.now).toIoDuration();
    try state.handshaking.drive(state.gpa, &state.keyring, state.random.exposeMut().random(), state.wall.addDuration(passed), &expected);
    if (state.agreed == null) state.followEarly();
    if (state.handshaking.info != null and state.agreed == null) try state.connect();
}

/// Goes by what the handshake said of early data. A client's streams go by the limits it remembers, a server's by those its
/// client has just named: they come in the hello, and only the client's proof is missing.
///
/// Refused, nothing of it goes any more, and what went is in nobody's flight. The program is not told before the server is
/// proven: until then the word may be anybody's.
fn followEarly(state: *State) void {
    const handshaking = &state.handshaking;
    // A server that refuses has sent nothing by it: its packets of this space are the connection's own.
    if (state.role == .client and handshaking.early == .refused) {
        // The key may be gone already: the connection's own came with the same flight.
        state.keyring.discardEarly();
        return state.recovery.withdraw(state.gpa, state.now);
    }
    if (state.streams.is_early) return;
    const goes = if (state.role == .client) handshaking.early == .offered else handshaking.early == .taken;
    if (!goes) return;
    const known = if (state.role == .client) &handshaking.remembered else &handshaking.peer;
    state.streams.is_early = true;
    state.streams.allow(if (known.*) |*parameters| parameters else aegis.assert.never("early data goes by limits that are known"));
    if (state.trace) |trace| if (state.role == .client) trace.parametersRestored(&known.*.?);
    state.news.early = .ready;
}

/// Whether streams' frames go in packets: by the limits agreed on, or as early data. After a refusal nothing goes before
/// there are new keys, though the program does not know yet.
pub fn mayStream(state: *const State) bool {
    if (state.agreed != null) return true;
    return state.streams.is_early and (state.role == .server or state.keyring.sealsEarly());
}

/// A client hears what became of its early data, now that the server is proven. Refused, all its streams are gone, and where
/// `finish` waits for one of them that has come to nothing.
fn settleEarly(state: *State) void {
    if (!state.streams.is_early) return;
    state.streams.is_early = false;
    if (state.role == .server) return;
    const is_taken = state.handshaking.early == .taken;
    state.news.early = if (is_taken) .taken else .refused;
    if (is_taken) return;
    if (state.finishing != null and state.streams.unfinished > 0) state.close(.unfinished, "");
    state.streams.restart(state.gpa, state.now);
}

/// The handshake is complete: what the peer said of itself holds from here on.
fn connect(state: *State) Fault.Error!void {
    state.agreed = state.handshaking.peer orelse aegis.assert.never("a handshake is not complete without the peer's parameters");
    const parameters = &state.agreed.?;
    if (state.trace) |trace| trace.parametersSet(state.role.peer(), parameters);
    if (state.trace) |trace| trace.enter(.handshake_complete);
    state.settleEarly();
    state.streams.allow(parameters);
    state.streams.tellOpenable();
    state.local_ids.allow(parameters.active_connection_id_limit.widen(u64));
    state.allowSize();
    const idle = parameters.max_idle_timeout;
    if (idle.isPositive()) state.lifetime.agree(idle.convertClamped(.nanosecond, i64, .exact));
    if (parameters.stateless_reset_token) |token| state.ids.setFirstToken(token);
    // The id of another address of the server's is its number 1 (RFC 9000 §5.1.1). It does for any path, so it is one to
    // spare where nobody goes there.
    if (parameters.preferred_address) |*preferred| {
        try state.ids.add(&.{ .sequence = 1, .retire_prior_to = 0, .connection_id = preferred.connection_id, .reset_token = preferred.reset_token });
        if (state.goes_to_preferred) state.offer = Path.preferredFrom(&state.path.address, preferred);
    }
    state.news.connected = true;
    // A server's handshake is confirmed when it is complete (RFC 9001 §4.1.2).
    if (state.role == .client) return;
    state.handshake_done = .due;
    state.confirm();
}

/// Both ends are done with the handshake: its keys go.
pub fn confirm(state: *State) void {
    if (state.is_confirmed) return;
    state.is_confirmed = true;
    if (state.trace) |trace| trace.enter(.handshake_confirmed);
    state.is_seen = true;
    state.path.is_validated = true;
    state.news.confirmed = true;
    state.discard(.initial);
    state.discard(.handshake);
}

/// Takes a token for the next connection. The server may send it twice, and may give another later (RFC 9000 §19.7): the
/// last is kept. One a hello would not fit beside is of no use.
pub fn takeToken(state: *State, token: []const u8) void {
    if (token.len > max_token) return;
    if (state.has_new_token and std.mem.eql(u8, state.token.constItems(), token)) return;
    state.token = .init;
    state.token.appendSlice(token) catch aegis.assert.never("its length was checked");
    state.has_new_token = true;
    state.news.token = true;
}

/// Whether the client is to have a token, a first one or one for where it is now, as none it has holds there. It is proven
/// to be there, and nobody begins to leave.
pub fn wantsToken(state: *const State) bool {
    if (state.role == .client or !state.is_confirmed or !state.lifetime.isAlive() or state.finishing != null) return false;
    if (!state.path.is_validated) return false;
    const last = &(state.address_token.address orelse return true);
    return !Path.isSameHost(last, &state.path.address);
}

/// Lets go of a space: its keys, its numbers and its bytes.
pub fn discard(state: *State, space: Space) void {
    if (!state.keyring.canWrite(space) and !state.keyring.canRead(space)) return;
    state.keyring.discard(space);
    state.recovery.discard(state.gpa, state.now, space);
    state.handshaking.discard(state.gpa, space);
    state.acks.set(space, .{});
}

/// Keeps a packet whose keys are not here yet. Past a few it is dropped, as if it were lost.
pub fn keepForLater(state: *State, bytes: []const u8, arrival: Arrival) Allocator.Error!void {
    if (state.too_soon.isFull() or bytes.len > max_too_soon_len) return;
    const copy = try state.gpa.dupe(u8, bytes);
    state.too_soon.append(.{ .bytes = copy, .arrival = arrival }) catch aegis.assert.never("the table is not full");
}

/// The largest datagram that fits a packet the path is known to carry, and that the peer takes. 0 where it takes none.
pub fn maxDatagram(state: *const State) usize {
    return state.largestIn(state.recovery.packetSize());
}

/// The largest that still goes where it was accepted before the packets became smaller: in a packet of its own, as large
/// as it needs. It may be lost, and is told of then.
pub fn mostDatagram(state: *const State) usize {
    return state.largestIn(max_packet);
}

fn largestIn(state: *const State, packet: usize) usize {
    const agreed = if (state.agreed) |*parameters| parameters else return 0;
    // A frame without a length has one byte before its data.
    const of_peer = agreed.max_datagram_frame_size -| 1;
    return @intCast(@min(of_peer, packet - state.packetCost() - 1)); // safe: at most a packet
}

/// The bytes of a 1-RTT packet besides its frames, at most.
fn packetCost(state: *const State) usize {
    return 1 + state.peerId().len() + wire.packet_number.Len.four.bytes() + wire.packet.tag_len;
}

/// How large the next datagram for the socket may be. Packets of the handshake's end and probes are of the size every path
/// carries: a probe that is swallowed with the packets it asks about would say nothing.
pub fn datagramSize(state: *const State) usize {
    if (!state.is_confirmed or !state.lifetime.isAlive() or state.recovery.isProbing(.application)) return least_packet;
    const usual: usize = state.recovery.packetSize();
    const waiting = state.datagrams.foremost() orelse return usual;
    return std.math.clamp(state.packetCost() + 1 + waiting.len, usual, max_packet);
}

// What `Recovery` tells of.

pub fn onAcknowledged(state: *State, space: Space, sent_at: Instant, record: Recovery.Record) Allocator.Error!void {
    switch (record) {
        .ack => |largest| state.acks.getPtr(space).acknowledged(largest),
        .crypto => |range| try state.handshaking.dataAcknowledged(state.gpa, space, range),
        .stream => |bytes| try state.streams.dataAcknowledged(state.gpa, bytes),
        .reset_stream => |id| state.streams.resetAcknowledged(state.gpa, id, 0),
        .reset_stream_at => |reset| state.streams.resetAcknowledged(state.gpa, reset.id, reset.reliable_size),
        .retire_connection_id => state.ids.retireAcknowledged(),
        .new_connection_id => |sequence| state.local_ids.acknowledged(sequence),
        .new_token => |which| state.address_token.acknowledged(which),
        .handshake_done => state.handshake_done = .acknowledged,
        .datagram => |number| state.datagrams.tell(number, .received, state.now, sent_at),
        .stop_sending, .max_data, .max_stream_data, .max_streams => {},
    }
}

pub fn onLost(state: *State, space: Space, sent_at: Instant, record: Recovery.Record) Allocator.Error!void {
    switch (record) {
        .ack => {},
        .datagram => |number| state.datagrams.tell(number, .lost, state.now, sent_at),
        .retire_connection_id => |sequence| state.ids.retireLost(sequence),
        else => try state.onProbe(space, record),
    }
}

/// Has what a packet held sent again that is late, and may still come. Returns whether it goes now, and not once its stream
/// has nothing else to send.
pub fn onOverdue(state: *State, space: Space, record: Recovery.Record) Allocator.Error!bool {
    switch (record) {
        .stream => |bytes| return state.streams.dataOverdue(state.gpa, bytes),
        else => try state.onProbe(space, record),
    }
    return true;
}

/// Has what a packet held sent again. Datagrams go once, and an id is told of again only when its packet is lost.
pub fn onProbe(state: *State, space: Space, record: Recovery.Record) Allocator.Error!void {
    switch (record) {
        .ack, .datagram, .retire_connection_id => {},
        .crypto => |range| try state.handshaking.dataLost(state.gpa, space, range),
        .stream => |bytes| try state.streams.dataLost(state.gpa, bytes),
        .reset_stream => |id| state.streams.resetLost(id, 0),
        .reset_stream_at => |reset| state.streams.resetLost(reset.id, reset.reliable_size),
        .new_connection_id => |sequence| state.local_ids.lost(sequence),
        .new_token => |which| state.address_token.lost(which),
        .stop_sending => |id| state.streams.stopLost(id),
        .max_data => state.streams.maxDataLost(),
        .max_stream_data => |id| state.streams.maxStreamDataLost(id),
        .max_streams => |direction| state.streams.maxStreamsLost(direction),
        .handshake_done => {
            if (state.handshake_done == .sent) state.handshake_done = .due;
        },
    }
}
