//! One QUIC connection, of either role, as a machine without I/O (RFC 9000, 9001, 9002, 9221). Datagrams and the time
//! go in, datagrams and the next time to call go out. It reads no clock and asks nobody for randomness: the caller
//! gives the one with each call and a seed of the other once.
//!
//! ```
//! connection.receive(now, via, &from, mark, datagram)  a datagram came to socket `via`
//! while (connection.send(now, &buffer)) ...  the datagrams to send, and where, after anything else was called
//! connection.deadline(), expire(now)         when to call back, and that
//! while (connection.next()) |event| ...      what the application should hear
//! ```
//!
//! It is made where it stays and is not copied or moved: it holds keys, and the handshake reads from it. One task uses
//! it at a time.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const State = @import("State.zig");
const Streams = @import("Streams.zig");
const Datagrams = @import("Datagrams.zig");
const Handshaking = @import("Handshaking.zig");
const Fault = @import("Fault.zig");
const Lifetime = @import("Lifetime.zig");
const Marks = @import("Marks.zig");
const Path = @import("Path.zig");
pub const Event = @import("Event.zig").Event;
const Options = @import("Options.zig").Options;
const Urgency = @import("Urgency.zig").Urgency;
const incoming = @import("incoming.zig");
const outgoing = @import("outgoing.zig");
const timers = @import("timers.zig");
const Allocator = std.mem.Allocator;
const Instant = time.Instant;
const Span = time.Span;
const StreamId = wire.StreamId;

/// A datagram to send, `bytes`, where, `to`, by which of the caller's sockets, `via`, and the ECN mark it is to have, `mark`:
/// `.none` without `Settings.marks`. `via` is 0 until `move` names another socket.
pub const Outgoing = outgoing.Outgoing;
/// A socket `move` is given: its number, and what it can do.
pub const Way = Path.Way;
/// Why `move` is called.
pub const Trial = State.Trial;
pub const MoveError = State.MoveError;

/// The bytes `send` needs room for.
pub const max_datagram_size = State.max_packet;

pub const InitError = Handshaking.InitError;
/// The connection is over or not made yet, or `finish` was called: then it goes on for what was finished, and nothing new
/// begins.
const NotOpen = error{ConnectionClosed};
pub const OpenError = Streams.OpenError || NotOpen;
pub const WriteError = Streams.WriteError || NotOpen;
pub const FinishError = Streams.FinishError || NotOpen;
pub const ResetAtError = Streams.ResetAtError || NotOpen;
pub const StreamError = error{ UnknownStream, WrongDirection } || NotOpen;
pub const AskError = Streams.AskError;
pub const ReadError = Streams.ReadError;
/// What `fate` says.
pub const Fate = Streams.Fate;
/// How much of a stream that is reset is still delivered.
pub const Reliable = Streams.Reliable;
/// What `which` and `prioritizeTheirs` found.
pub const Which = Streams.Which;
pub const SendDatagramError = Datagrams.SendError || NotOpen || error{
    /// It fits no packet, or the peer takes none so large. `maxDatagram` says what goes.
    TooLarge,
};

/// Private: everything is in it.
state: State,

const Connection = @This();

/// Makes a connection in place. What `options` refers to, the protocols, pins and credentials' names, stays the
/// caller's and in place for the connection's life. After an error there is nothing to undo.
///
/// A client has its first datagram ready to send.
pub fn init(connection: *Connection, gpa: Allocator, now: Instant, options: Options) InitError!void {
    return connection.state.init(gpa, now, &options);
}

/// Erases the keys and gives all memory back. The peer is not told: `close` does that.
pub fn deinit(connection: *Connection) void {
    connection.state.deinit();
    connection.* = undefined;
}

// The network's side.

/// Takes a datagram that reached the caller's socket `via` from `from` at `now`, which may be a while ago: `readDatagram`
/// says just that time. A caller with one socket gives 0. `mark` is the ECN mark it came with, `.none` where the socket does
/// not tell. Its bytes are changed and are the caller's again after.
///
/// A client whose address changes is followed: `send` says where each datagram goes.
pub fn receive(connection: *Connection, now: Instant, via: u8, from: *const std.Io.net.IpAddress, mark: wire.Mark, datagram: []u8) void {
    connection.at(now);
    incoming.receive(&connection.state, now, via, from, mark, datagram);
    connection.state.settleFinish();
}

/// The next datagram to send, written into `buffer`, which has room for `max_datagram_size` bytes. Null where there is
/// none now: call again after any other call, and at `deadline`.
pub fn send(connection: *Connection, now: Instant, buffer: []u8) ?Outgoing {
    connection.at(now);
    connection.state.datagrams.expire(now);
    connection.state.settleFinish();
    return outgoing.send(&connection.state, buffer);
}

/// When to call `expire`, and `send` after it, if nothing else is called before. Null: never.
pub fn deadline(connection: *const Connection) ?Instant {
    return timers.deadline(&connection.state);
}

/// Does what time alone brings about. Harmless where nothing is due.
pub fn expire(connection: *Connection, now: Instant) void {
    connection.at(now);
    timers.expire(&connection.state);
}

/// Whether nothing is left to do: no datagram of it will be answered any more, and its ids are free.
pub fn isOver(connection: *const Connection) bool {
    return connection.state.lifetime.phase == .over;
}

/// Time does not go back, whatever a caller's clock says.
fn at(connection: *Connection, now: Instant) void {
    const state = &connection.state;
    if (now.compare(state.now) == .gt) state.now = now;
    if (state.trace) |trace| trace.now = state.now;
}

/// What the application should hear next.
pub fn next(connection: *Connection) ?Event {
    const state = &connection.state;
    const news = &state.news;
    if (news.early) |said| {
        news.early = null;
        return .{ .early = said };
    }
    if (news.connected) {
        news.connected = false;
        return .connected;
    }
    if (news.confirmed) {
        news.confirmed = false;
        return .confirmed;
    }
    if (news.token) {
        news.token = false;
        return .token;
    }
    if (state.agreed != null or state.streams.is_early) {
        if (state.streams.nextEvent(state.gpa)) |event| return event;
    }
    if (news.datagrams and state.agreed != null) {
        news.datagrams = false;
        return .datagrams;
    }
    if (state.datagrams.hasNews()) return .reports;
    if (news.moved) |moved| {
        news.moved = null;
        return .{ .moved = moved };
    }
    if (news.stayed) {
        news.stayed = false;
        return .stayed;
    }
    if (state.lifetime.isAlive() or news.is_end_told) return null;
    news.is_end_told = true;
    return .{ .closed = state.lifetime.ending orelse .idle };
}

/// The words the connection was closed with, by whichever end. For a person who looks for the fault; anybody may have
/// written them.
pub fn closeReason(connection: *const Connection) []const u8 {
    return connection.state.lifetime.words();
}

// The handshake.

/// What the handshake needs from the application: a server's choice for this client, a chain to be verified, a
/// signature by a key that is not here. Null where it needs nothing. The bytes in it are lent until `provide`.
pub fn request(connection: *Connection) ?Handshaking.Request {
    if (!connection.state.lifetime.isAlive()) return null;
    return connection.state.handshaking.request();
}

/// Answers `request`, and goes on with the handshake. An answer the handshake cannot use closes the connection.
pub fn provide(connection: *Connection, now: Instant, asked: Handshaking.Request, answer: Handshaking.Answer) void {
    connection.at(now);
    const state = &connection.state;
    if (!state.lifetime.isAlive()) return;
    state.handshaking.provide(asked, answer) catch |err| return state.fail(err);
    state.drive() catch |err| state.fail(err);
}

/// What was agreed in the handshake: the protocol, the cipher, and who the peer is, `pin` where it is known by its
/// raw public key. Null before `connected`, and answered from then until `deinit`, however the connection ends.
pub fn info(connection: *const Connection) ?Handshaking.Info {
    if (connection.state.agreed == null) return null;
    return connection.state.handshaking.info;
}

/// The peer's own certificate, DER, where the options said `keep_peer_leaf`. Its key signed the handshake, and its chain
/// passed what the options asked for: with `verify = .none` nothing checked it, and anybody may have made it. Null before
/// `connected`, and for a peer that proved none: a raw public key, a resumed session, a client without one. Lent until
/// `deinit`.
pub fn peerLeaf(connection: *const Connection) ?[]const u8 {
    if (connection.state.agreed == null) return null;
    return connection.state.handshaking.tls.peerLeaf();
}

/// Whether the server asked for a certificate, at either end, and whether or not the handshake came to anything.
pub fn certificateRequested(connection: *const Connection) bool {
    return connection.state.handshaking.tls.certificateRequested();
}

/// The TLS alert this end closed the connection with, null where it closed for another reason or not at all.
pub fn alertSent(connection: *const Connection) ?u8 {
    const ending = connection.state.lifetime.ending orelse return null;
    if (ending != .fault) return null;
    return Fault.codeOf(ending.fault, connection.state.handshaking.alert()).alert();
}

/// After a handshake that ended because the server did not take the client's Encrypted Client Hello: the configurations
/// to try again with on a new connection (RFC 9849 §6.1.6), or nothing where the server has none any more. Null for any
/// other outcome. Lent until `deinit`.
pub fn echRetryConfigs(connection: *const Connection) ?[]const u8 {
    return connection.state.handshaking.tls.echRetryConfigs();
}

/// How early data stands. After the connection ended it is what was known by then.
pub const Early = enum {
    /// There is none, and there was none.
    none,
    /// It goes, and the handshake is not done. Where the connection ends now, nobody knows whether the server acted on it.
    going,
    /// The handshake is done, and what came before counts.
    taken,
    /// The handshake is done, and the server did nothing with what came before.
    refused,
};

pub fn early(connection: *const Connection) Early {
    const state = &connection.state;
    if (state.streams.is_early) return .going;
    if (state.agreed == null) return .none;
    return switch (state.handshaking.early) {
        .none, .offered => .none,
        .taken => .taken,
        .refused => .refused,
    };
}

// Streams.

/// Whether anything new can be sent: the handshake is done or early data goes, nobody closed the connection, and `finish`
/// was not called.
pub fn isOpen(connection: *const Connection) bool {
    const state = &connection.state;
    return (state.agreed != null or state.streams.is_early) and state.lifetime.isAlive() and state.finishing == null;
}

fn checkOpen(connection: *const Connection) NotOpen!void {
    if (!connection.isOpen()) return error.ConnectionClosed;
}

/// Whether both ends are known to be done with the handshake.
pub fn isConfirmed(connection: *const Connection) bool {
    return connection.state.is_confirmed;
}

/// Whether the peer is known to be at the address it sends from: a client's own packets show that during the handshake, or
/// its token before (RFC 9000 §8.1).
pub fn isAddressProven(connection: *const Connection) bool {
    return connection.state.path.is_validated;
}

/// How far a server's handshake has come with its client.
pub const Progress = enum {
    begun,
    /// It has its answer to the client's first words.
    answered,
    /// The client has read that: a packet came that is sealed with what the answer gave it. A stranger cannot send one.
    read,
};

pub fn progress(connection: *const Connection) Progress {
    const keyring = &connection.state.keyring;
    if (!keyring.canRead(.initial)) return .read;
    return if (keyring.canWrite(.handshake)) .answered else .begun;
}

/// The version the connection goes on in. It may be another than it began in, and is settled once the handshake is done: what
/// the server gives for later connections (`newToken`, `giveToken`) is for that version alone (RFC 9369 §5).
pub fn version(connection: *const Connection) wire.SpokenVersion {
    return connection.state.keyring.version;
}

/// Where the peer is sent to now. A client's address can change while it is connected.
pub fn peerAddress(connection: *const Connection) *const std.Io.net.IpAddress {
    return &connection.state.path.address;
}

/// When a datagram of the peer's came last: one with a packet that opened and had not come before, so a stranger's word or a
/// copy is none. Before the first it is when the connection was made. It is the moment `receive` was told.
pub fn heardAt(connection: *const Connection) Instant {
    return connection.state.lifetime.heard_at;
}

/// The number of the socket the peer is sent to by now.
pub fn socketInUse(connection: *const Connection) u8 {
    return connection.state.path.way.number;
}

/// Whether a socket is this connection's still: packets go by it or are tried by it, some that are on their way may come to
/// it, or it is where a server prefers its client to come.
pub fn uses(connection: *const Connection, number: u8) bool {
    const state = &connection.state;
    if (state.path.way.number == number or state.isReachedBy(number)) return true;
    for ([_]*const ?Path{ &state.kept, &state.tried }) |other| if (other.*) |*path| {
        if (path.way.number == number) return true;
    };
    return false;
}

/// Goes over to another of the caller's sockets than `socketInUse`, a client's connection does, with everything it has: the
/// server is asked by it, from now on and again and again, and once its answer came by it all goes that way, and the event
/// `moved` says so. Until then all goes on by the socket in use. Where no answer comes in three seconds, or three probe
/// timeouts if that is longer, and the socket in use has one, the event `stayed` says that. Where it has none either the
/// asking goes on.
///
/// What was known of the way does not hold for the new one: how much it carries, how fast, how large, and whether with ECN
/// marks is found out anew (RFC 9000 §9.4).
pub fn move(connection: *Connection, now: Instant, way: *const Way, why: Trial) MoveError!void {
    connection.at(now);
    connection.state.tryWay(way, why) catch |err| switch (err) {
        error.NotClient, error.NotConfirmed, error.MigrationDisabled, error.NoConnectionId, error.ConnectionClosed => |refused| return refused,
        else => |fault| {
            connection.state.fail(fault);
            return error.ConnectionClosed;
        },
    };
}

/// Whether the caller is to give another socket, by `move`, or to say that it has none, by `noWay`: a packet that asks for an
/// answer has had none for three probe timeouts, with `Settings.roams`. `deadline` counts the moment.
pub fn wantsWay(connection: *const Connection) bool {
    return connection.state.wantsWay();
}

/// The caller has no other socket for it now. It is asked again a second later.
pub fn noWay(connection: *Connection, now: Instant) void {
    connection.at(now);
    connection.state.noWay();
}

/// The system says that nothing this connection sends can go to the server at all. A client that never heard a word of the
/// server's is over with that, and `closed` says `no_route`. For any other connection it is nothing: a way may be gone for a
/// moment, and `wantsWay` and the idle time are for that.
pub fn noRoute(connection: *Connection, now: Instant) void {
    connection.at(now);
    const state = &connection.state;
    if (state.role == .server or state.peer_source != null or state.retry != null or !state.lifetime.isAlive()) return;
    state.lifetime.end(.no_route);
    state.endDatagrams();
}

/// The id the peer is sent to by. A new one has another reset token.
pub fn peerId(connection: *const Connection) *const wire.ConnectionId {
    return connection.state.peerId();
}

/// The token of the stateless reset with which a server that forgot the connection ends it now, for whoever sorts
/// datagrams: such a one comes to an id nobody has. Null where there is none.
pub fn peerResetToken(connection: *const Connection) ?wire.ResetToken {
    return connection.state.peerToken();
}

/// Whether the peer is to have one more id to send to: `giveId`. Once the handshake is done it has up to four, as many as it
/// keeps, so that it has one that nobody saw before for each address it goes to (RFC 9000 §9.5). A connection that is given
/// none works, and its client can move only where nothing but a router changes its address.
pub fn wantsId(connection: *const Connection) bool {
    return connection.state.lifetime.isAlive() and connection.state.local_ids.isWanted();
}

/// Gives the peer one more id, where `wantsId` says so. It is random, as long as `local_id` and no other connection's, and
/// `reset_token` ends the connection where this end forgot it. What comes to it from here on is this connection's.
pub fn giveId(connection: *Connection, id: *const wire.ConnectionId, reset_token: *const wire.ResetToken) void {
    connection.state.local_ids.add(id, reset_token);
}

/// Whether `takeGoneId` has one to give.
pub fn hasGoneId(connection: *const Connection) bool {
    return connection.state.local_ids.hasGone(connection.state.now);
}

/// An id of this end's that the peer gave up long enough ago that nothing comes to it any more: it is not the connection's
/// from here on. Null where there is none. Ask after `receive`; no deadline is set for it.
pub fn takeGoneId(connection: *Connection) ?wire.ConnectionId {
    return connection.state.local_ids.takeGone(connection.state.now);
}

/// Whether a server's client is to have a token for its next connection: `giveToken`. It is once the handshake is done, and
/// again once the client is proven to be at another address than the last was made for. A connection that is given none
/// works.
pub fn wantsToken(connection: *const Connection) bool {
    return connection.state.wantsToken();
}

/// Gives the client a token, where `wantsToken` says so, by which it is believed at once to be at `peerAddress` when it comes
/// the next time (RFC 9000 §8.1.3), in this connection's `version`. At most 128 bytes, copied, that say nothing to the
/// client and that nobody else can make: `Dispatch.addressToken` does.
pub fn giveToken(connection: *Connection, token: []const u8) void {
    connection.state.address_token.give(&connection.state.path.address, token);
}

/// The token the server gave last for this client's next connection, as `Options.Client.token`. Null before there is one:
/// the event `token` says when. Lent until `receive`. It says who comes back, so each is for one connection.
pub fn newToken(connection: *const Connection) ?[]const u8 {
    return if (connection.state.has_new_token) connection.state.token.constItems() else null;
}

/// Opens a stream. Where only early data goes it is `StreamLimitReached`, and `more_streams` says when the handshake is done.
pub fn open(connection: *Connection, direction: wire.Direction) OpenError!StreamId {
    try connection.checkOpen();
    if (connection.state.agreed == null) {
        connection.state.streams.awaitHandshake(direction);
        return error.StreamLimitReached;
    }
    return connection.openEarly(direction);
}

/// Opens a stream though the handshake may not be done, as the event `early` says that it can. At a client its data may reach
/// the server a second time from somebody else, and the server may take none of it: only for what does no harm twice. At a
/// server it goes to a client that has not proven itself.
///
/// Once the handshake is done it is `open`.
pub fn openEarly(connection: *Connection, direction: wire.Direction) OpenError!StreamId {
    try connection.checkOpen();
    return connection.state.streams.open(connection.state.gpa, connection.state.now, direction);
}

/// Whether a stream began before the handshake was done. What a server reads of one may have been sent a second time by
/// somebody else, until the event `connected`: that proves that the client of this connection is there.
pub fn isEarly(connection: *const Connection, id: StreamId) error{UnknownStream}!bool {
    return connection.state.streams.isEarly(id);
}

/// How many streams `open` would open now, one after the other. None while the handshake goes on, whatever `openEarly` may.
pub fn openable(connection: *const Connection, direction: wire.Direction) u64 {
    return if (connection.isOpen() and connection.state.agreed != null) connection.state.streams.openable(direction) else 0;
}

/// Whether there is no stream that goes both ways: each is over both ways, the peer has what was finished or never will, and
/// the application let go of it. One that was held when the peer refused it as early data counts until `letGoRefused`.
pub fn isSettled(connection: *const Connection) bool {
    return connection.state.streams.isSettled();
}

/// Where no stream can be opened now, the event `more_streams` says when one can, as after an `open` that failed.
pub fn wantStreams(connection: *Connection, direction: wire.Direction) void {
    if (!connection.isOpen()) return;
    if (connection.state.agreed == null) return connection.state.streams.awaitHandshake(direction);
    connection.state.streams.wantStreams(direction);
}

/// How many bytes `write` would take now: what the stream's window, the connection's and the buffer allow.
pub fn credit(connection: *const Connection, id: StreamId) StreamError!usize {
    try connection.checkOpen();
    return connection.state.streams.credit(id);
}

/// Whether `write` would say anything but 0: it takes bytes, or the stream has ended.
pub fn isWritable(connection: *const Connection, id: StreamId) AskError!bool {
    return connection.state.streams.isWritable(id);
}

/// Where a write would take nothing now, the event `writable` says when it does, as after one that was cut short.
pub fn wantCredit(connection: *Connection, id: StreamId) AskError!void {
    return connection.state.streams.wantCredit(id);
}

/// Copies as many of `bytes` as there is credit for, and returns how many. Where that is not all, the event `writable`
/// says when to go on.
pub fn write(connection: *Connection, id: StreamId, bytes: []const u8) WriteError!usize {
    return connection.writeParts(id, &.{bytes}, .more);
}

/// `write` of several parts one after the other, and of the stream's end behind them for `.end`, once all of them were
/// taken: what is written so goes in one packet where it fits.
pub fn writeParts(connection: *Connection, id: StreamId, parts: []const []const u8, after: Streams.After) WriteError!usize {
    try connection.checkOpen();
    return connection.state.streams.write(connection.state.gpa, id, parts, after);
}

/// Ends a stream after what was written. The event `finished` says when the peer has all of it.
pub fn finishStream(connection: *Connection, id: StreamId) FinishError!void {
    try connection.checkOpen();
    return connection.state.streams.finish(id);
}

/// Gives up sending on a stream. What the peer does not have yet it may never get.
pub fn resetStream(connection: *Connection, id: StreamId, code: u62) FinishError!void {
    try connection.checkOpen();
    return connection.state.streams.reset(connection.state.gpa, id, code);
}

/// Gives up sending on a stream, but for its beginning: that is sent until the peer has it, and read there before the code.
/// `.written` promises all that was written so far. Called again it can promise less and never more, and `resetStream` takes
/// all of it back; the code stays the one that was given first. `ResetAtUnsupported` where the peer did not say that it
/// takes such a reset: nothing was sent then, and the stream is as it was.
pub fn resetStreamAt(connection: *Connection, id: StreamId, code: u62, reliable: Reliable) ResetAtError!void {
    try connection.checkOpen();
    return connection.state.streams.resetAt(connection.state.gpa, id, code, reliable);
}

/// Asks the peer to stop sending on a stream, and throws away what came. A read says `StreamEnded` after it.
pub fn stopStream(connection: *Connection, id: StreamId, code: u62) StreamError!void {
    try connection.checkOpen();
    return connection.state.streams.stop(connection.state.gpa, id, code);
}

/// Sets how soon a stream's data goes. Streams as urgent take turns where they share; one that does not goes before
/// those that do, until it has nothing left.
pub fn prioritize(connection: *Connection, id: StreamId, urgency: Urgency, shares: bool) StreamError!void {
    try connection.checkOpen();
    return connection.state.streams.prioritize(id, urgency, shares);
}

/// `prioritize` by the id of a stream both ways that the peer opened or may open, whatever became of it: one this end has let
/// go of has data to send still, and one the peer names before its first frame came is not here yet. Works on after
/// `finish`, while what was finished goes.
pub fn prioritizeTheirs(connection: *Connection, id: StreamId, urgency: Urgency, shares: bool) NotOpen!Which {
    const state = &connection.state;
    if ((state.agreed == null and !state.streams.is_early) or !state.lifetime.isAlive()) return error.ConnectionClosed;
    return state.streams.prioritizeTheirs(id, urgency, shares);
}

/// What there is of a stream both ways, of either end's, whatever became of it: what `prioritizeTheirs` says, without setting
/// anything. For a frame or a datagram that names a stream by its id. It answers after the connection closed, too.
pub fn which(connection: *const Connection, id: StreamId) Which {
    return connection.state.streams.which(id);
}

/// Whether `read` would say anything but `empty`: there is data, or the end, or either side gave the stream up.
pub fn isReadable(connection: *const Connection, id: StreamId) AskError!bool {
    return connection.state.streams.isReadable(id);
}

/// Copies what a stream has to `into`, and gives the peer credit for as much. Works on what came before the connection
/// closed, too.
pub fn read(connection: *Connection, id: StreamId, into: []u8) ReadError!Streams.Copied {
    return connection.state.streams.read(connection.state.gpa, id, into);
}

/// `read` without the credit: `release` gives it.
pub fn takeInto(connection: *Connection, id: StreamId, into: []u8) ReadError!Streams.Copied {
    return connection.state.streams.takeInto(connection.state.gpa, id, into);
}

/// Lends what a stream has to read, until the next call on the connection: a datagram that comes can move it. `take` and
/// `release` say what became of it.
pub fn peek(connection: *Connection, id: StreamId) ReadError!Streams.Read {
    return connection.state.streams.peek(connection.state.gpa, id);
}

/// Is done with the first `count` bytes `peek` gave. The peer hears nothing of that yet.
pub fn take(connection: *Connection, id: StreamId, count: usize) AskError!void {
    return connection.state.streams.take(connection.state.gpa, id, count);
}

/// Has `nextReadable` give the stream from here on, for whoever looks after many and reads them without events.
pub fn follow(connection: *Connection, id: StreamId) AskError!void {
    return connection.state.streams.follow(id);
}

/// The next stream with something to read, of those that are followed: each once, and once more when it was read empty and
/// more came, or was reset. Null where there is none.
pub fn nextReadable(connection: *Connection) ?StreamId {
    return connection.state.streams.nextReadable();
}

/// Whether `nextReadable` has one to give.
pub fn hasReadable(connection: *const Connection) bool {
    return connection.state.streams.hasReadable();
}

/// Whether a call of the application's own, and not the peer, gave `nextReadable` one more since this was asked. Others
/// that wait for it are to be woken then.
pub fn wasListed(connection: *Connection) bool {
    return connection.state.streams.wasListed();
}

/// Gives the peer credit for `count` bytes that were taken: once what they were turned into is gone too. Once for each byte,
/// and before `letGo`: to give back more than was taken is a mistake of the program's, and stops it.
pub fn release(connection: *Connection, id: StreamId, count: usize) AskError!void {
    return connection.state.streams.release(connection.state.gpa, id, count);
}

/// Whether frames of the streams besides their data wait to go, as credit does once enough was given back. `send` writes
/// them.
pub fn isControlDue(connection: *const Connection) bool {
    return connection.state.streams.hasControl();
}

/// Keeps a stream when all of it is over, for whoever asks about it instead of listening to events. It counts against its
/// limit until `letGo`, so that a peer that opens and resets streams gets no further than its limit.
pub fn hold(connection: *Connection, id: StreamId) error{UnknownStream}!void {
    return connection.state.streams.hold(id);
}

/// Is done with a stream that was held. What was not ended is given up with this code, both ways; what was finished still
/// goes.
pub fn letGo(connection: *Connection, id: StreamId, code: u62) error{UnknownStream}!void {
    return connection.state.streams.letGo(connection.state.gpa, id, code);
}

/// Is done with a stream both ways that was held when the peer refused it as early data: once for each. `letGo` would name
/// a new stream, as the ids begin anew.
pub fn letGoRefused(connection: *Connection) void {
    connection.state.streams.letGoRefused();
}

/// How a stream stands, each way: whether the peer has what was finished, or gave up its half, and with which code. It
/// changes with the events `finished`, `stopped` and `reset`, with a `readable`, and with this end's own calls.
pub fn fate(connection: *const Connection, id: StreamId) error{UnknownStream}!Fate {
    return connection.state.streams.fate(id);
}

/// How many bytes written the peer has not acknowledged, sent or not: 0 once it has all, and of a stream that was reset.
/// After `resetStreamAt` those count that it promised.
pub fn held(connection: *const Connection, id: StreamId) AskError!u64 {
    return connection.state.streams.held(id);
}

/// `held` of all streams together, those the application let go of among them.
pub fn heldInAll(connection: *const Connection) u64 {
    return connection.state.streams.outflow.buffered;
}

// Datagrams.

/// The largest datagram `sendDatagram` takes now. 0 where the peer takes none, and before the handshake is done.
///
/// It is what fits a packet the path is known to carry, so it may become larger, and also smaller: the peer goes to another
/// address, or the path begins to swallow what it carried. It is never less than what fits 1200 bytes, so a program that
/// keeps to that need not ask again. What was accepted goes, whatever this says later.
pub fn maxDatagram(connection: *const Connection) usize {
    return connection.state.maxDatagram();
}

/// Queues a copy of `bytes` as a datagram: sent once, or not at all. It never waits. `expires` is counted from
/// `now`.
pub fn sendDatagram(connection: *Connection, now: Instant, bytes: []const u8, options: Datagrams.Options) SendDatagramError!void {
    return connection.sendDatagramParts(now, &.{bytes}, options);
}

/// `sendDatagram` of one whose bytes are those of `parts`, one part after another: a header and what it is about, which need
/// not be copied together first.
pub fn sendDatagramParts(connection: *Connection, now: Instant, parts: []const []const u8, options: Datagrams.Options) SendDatagramError!void {
    try connection.checkOpen();
    var whole: usize = 0;
    for (parts) |part| whole +|= part.len;
    if (connection.maxDatagram() == 0 or whole > connection.maxDatagram()) return error.TooLarge;
    connection.at(now);
    return connection.state.datagrams.sendParts(connection.state.gpa, connection.state.now, parts, options);
}

/// How many datagrams never went because the queue was full: each time either the oldest of the least urgent, or the new one
/// where all that waited were more urgent. One that was too old, or replaced, is not among them. A program that looks before
/// and after it sends knows whether it pushed one out, without a report.
pub fn crowdedOut(connection: *const Connection) u64 {
    return connection.state.datagrams.crowded_out;
}

/// Whether a datagram waits to be read. None does before the handshake is done: one that came so early waits for that.
pub fn hasDatagrams(connection: *const Connection) bool {
    return connection.state.agreed != null and connection.state.datagrams.arrived.len > 0;
}

/// The bytes of the datagram `readDatagram` gives next. Null where none waits.
pub fn nextDatagramLen(connection: *Connection) ?usize {
    if (connection.state.agreed == null) return null;
    return connection.state.datagrams.nextLen();
}

/// The oldest datagram that came, and when. Lent until the next call. Null where none waits.
pub fn readDatagram(connection: *Connection) ?Datagrams.Received {
    if (connection.state.agreed == null) return null;
    return connection.state.datagrams.read();
}

/// How many datagrams that came gave way to newer ones before they were read.
pub fn overflowed(connection: *const Connection) u64 {
    return connection.state.datagrams.overflowed;
}

/// Whether `readReports` has anything to give.
pub fn hasReports(connection: *const Connection) bool {
    return connection.state.datagrams.hasReports();
}

/// Moves what became of datagrams with a number to `into`, oldest first, and returns how many. A batch for each tick.
pub fn readReports(connection: *Connection, into: []Datagrams.Report) usize {
    return connection.state.datagrams.readReports(into);
}

// The connection.

/// How fast it goes now, for an application that chooses how much it sends.
pub const Sending = struct {
    /// Bytes a second the window allows. With BBR, those the path was found to deliver.
    rate: f64,
    /// The round trip: smoothed, the newest, and the least there was.
    smoothed: Span,
    newest: Span,
    least: Span,
    /// The share of packets lost, of late: 0 to 1.
    loss: f64,
    /// How many packets came after all that had been called lost: the path lets some overtake others.
    returned: u64,
    /// Bytes that wait to be sent, and how long they take at this rate.
    queued: u64,
    queue_time: Span,
    /// Bytes that may be in flight, and that are.
    window: u64,
    in_flight: u64,
    /// The bytes of a full packet: what the path is known to carry.
    packet: usize,
    /// How far ECN has come, and how many packets a router marked as its row was long.
    marks: Marks.Phase,
    marked: u64,
};

pub fn sending(connection: *const Connection) Sending {
    const recovery = &connection.state.recovery;
    const rate = recovery.rate();
    const queued = connection.state.streams.outflow.unsent + connection.state.datagrams.waiting_bytes;
    return .{
        .rate = rate,
        .smoothed = recovery.rtt.smoothed,
        .newest = recovery.rtt.latest,
        .least = recovery.rtt.least,
        .loss = recovery.loss,
        .returned = recovery.missing.returned,
        .queued = queued,
        .queue_time = time.fromSeconds(@as(f64, @floatFromInt(queued)) / rate),
        .window = recovery.congestion.window,
        .in_flight = recovery.in_flight,
        .packet = recovery.packetSize(),
        .marks = recovery.marks.phase,
        .marked = recovery.marks.congested,
    };
}

/// How many packets came that could not be read: cut short, or not QUIC's at all. A few are a bad line or a stranger;
/// many say that something on the way changes datagrams.
pub fn unreadable(connection: *const Connection) u64 {
    return connection.state.unreadable;
}

/// Sends a PING, so that the peer answers: a round trip is measured, and neither end is idle.
pub fn ping(connection: *Connection) void {
    connection.state.is_ping_due = true;
}

/// Changes the keys of 1-RTT packets as soon as that is allowed. It happens by itself before a cipher's limit.
pub fn updateKeys(connection: *Connection) void {
    connection.state.is_update_wanted = true;
}

/// Writes an event of the program's own into the connection's trace, as `qlog.Trace.note` says. Nothing without one.
pub fn note(connection: *Connection, now: Instant, comptime name: []const u8, data: anytype) void {
    const trace = connection.state.trace orelse return;
    connection.at(now);
    trace.note(name, data);
}

/// Ends the connection now, with a code of the application's and words for a person, of which 128 bytes are kept. What
/// was not sent is dropped. `send` gives the datagram that tells the peer.
pub fn close(connection: *Connection, now: Instant, code: u62, reason: []const u8) void {
    connection.at(now);
    connection.state.close(.{ .here = .{ .application = code } }, reason);
}

/// Ends the connection once the peer has everything of the streams that were finished and all that `resetStreamAt`
/// promised, and the datagrams have gone; after `timeout` in any case. Nothing new can be sent meanwhile. A stream that was
/// not finished is not waited for.
pub fn finish(connection: *Connection, now: Instant, code: u62, reason: []const u8, timeout: Span) void {
    connection.at(now);
    const state = &connection.state;
    if (state.finishing != null or !state.lifetime.isAlive()) return;
    state.finishing = .{ .cause = .{ .application = code }, .until = state.now.saturatingAdd(timeout) };
    const kept = reason[0..@min(reason.len, Lifetime.max_reason)];
    state.finishing.?.reason.appendSlice(kept) catch aegis.assert.never("the words were cut to the room");
    state.settleFinish();
}
