//! One connection of an endpoint: streams, datagrams, and its end. Any number of tasks may use it at once.
//!
//! It is a handle: a copy is the same connection. It is good until `deinit`, which comes once, after its streams'.
//!
//! `open`, `accept` and `receiveDatagram` wait, for a task that does one thing. A loop of the program's own has `tryOpen`,
//! `tryAccept` and `takeDatagrams`, which do not, and `wait` for whatever comes first, with a timeout.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const Machine = @import("../connection/Connection.zig");
const Datagrams = @import("../connection/Datagrams.zig");
const Handshaking = @import("../connection/Handshaking.zig");
const Lifetime = @import("../connection/Lifetime.zig");
const Urgency = @import("../connection/Urgency.zig").Urgency;
const clock = @import("clock.zig");
const Hub = @import("Hub.zig");
const Link = @import("Link.zig");
const Stream = @import("Stream.zig");
const options_of = @import("options.zig");
const Direction = wire.Direction;
const Io = std.Io;

/// Private: the endpoint and the connection.
hub: *Hub,
link: *Link,

const Connection = @This();

/// The connection is over, and `ending` says why; or `finish` was called: then nothing new begins, and `ending` is null
/// until what was finished has gone.
const Closed = error{ConnectionClosed};
pub const Wanted = Link.Wanted;
pub const WaitError = Link.WaitError;

/// The program is done with the connection. One that is not over is closed, with code 0.
pub fn deinit(connection: Connection, io: Io) void {
    connection.deinitWith(io, 0, "");
}

/// `deinit` that closes with a code of the program's and words for a person, of which 128 bytes are kept, where the
/// connection is not over. Called in place of `deinit`.
pub fn deinitWith(connection: Connection, io: Io, code: u62, reason: []const u8) void {
    connection.close(io, code, reason);
    connection.link.part(io);
    connection.link.release();
}

/// Whether the two are handles of one connection: a server finds by it who of its players has left.
pub fn eql(connection: Connection, other: Connection) bool {
    return connection.link == other.link;
}

fn machineOf(guard: *Link.Guarded.Guard) *Machine {
    return guard.value().machine orelse aegis.assert.never("the program gets a connection once it is made");
}

/// Has the sending task look at the connection.
fn wake(connection: Connection, io: Io) void {
    connection.hub.schedule.ready(io, &connection.link.node);
}

/// Waits until one of `wanted` holds, looked at together, and returns the place in `wanted` of the first that does, at once
/// where one does already: nothing that comes between a call that does not wait and this one is missed. Others behind it may
/// hold too, and another task may be quicker, so ask what it names with a call that does not wait. Streams are named by
/// their `id`.
///
/// Most of `wanted` are of a state, and what is over always holds: `confirmed` from then on, `closed`, `readable` once the
/// end was read or the stream given up, `writable` after `finish`, and both once the stream was let go, whichever task did. A
/// loop takes such a thing out of `wanted`, or it never waits again.
///
/// The others are of news since the caller looked, and a loop round them waits: `Stream.changedSince` for what
/// `Stream.fate` said, `said` for `word`, and `moved` for `moves`. Ask first, then look at what is to be done, then wait
/// with what was said. By the first a server that holds an answer back hears that its client gave up, whatever else the client sends meanwhile, and
/// whoever finished a stream that the peer has all of it.
///
/// Of streams that were opened early: where the server does not take them, a wait that goes on then returns the first place
/// that names a stream, and the calls on it say `EarlyRejected`. Their ids begin anew after, so a loop has `confirmed` in
/// `wanted` until that holds, and asks each such stream then. What `Stream.changedSince` made is about the stream it was
/// asked of for good, and holds once that is gone.
///
/// What came before the connection closed goes before `ConnectionClosed`.
///
/// For many streams there is `any_readable`: the look costs the same for one as for a thousand, and `nextReadable` says
/// which they are.
pub fn wait(connection: Connection, io: Io, wanted: []const Wanted, timeout: Io.Timeout) WaitError!usize {
    var guard = try connection.link.core.acquire(io);
    defer guard.deinit(io);
    return connection.link.wait(&guard, io, &connection.hub.schedule, wanted, timeout);
}

fn waitFor(connection: Connection, guard: *Link.Guarded.Guard, io: Io, wanted: Wanted) (Io.Cancelable || Closed)!void {
    return connection.link.waitFor(guard, io, &connection.hub.schedule, wanted);
}

/// How often `say` and `sayOne` were called, wrapping. For `wait`, which is told the count that was seen.
pub fn word(connection: Connection, io: Io) u32 {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return guard.value().word;
}

/// Wakes the tasks that wait for a word of the program's own, for what the connection knows nothing of. Set what you have
/// to say first, then call this. A loop that another thread tells to end:
///
/// ```
/// while (true) {
///     const seen = connection.word(io); // before the look, so that nothing said after it is missed
///     if (is_ending.load(.acquire)) break;
///     // take what came
///     _ = try connection.wait(io, &.{ .datagrams, .{ .said = seen } }, .none);
/// }
///
/// is_ending.store(true, .release); // the other thread
/// connection.say(io);
/// ```
///
/// On a connection that is over it does no harm.
pub fn say(connection: Connection, io: Io) void {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().say(io);
}

/// `say` that wakes one of the tasks that wait for a word: for something any one of them can do, where to wake a hundred is
/// a hundred looks for nothing. Those that waited longest are first, and each word chooses one that was not chosen yet. A
/// task that was chosen and leaves its wait for something else, a timeout or something before `said` in its `wanted`, has
/// the next one woken in its place.
///
/// The others still sleep, and may hear of the word when something else wakes them. So look for what is to be done, whoever
/// wakes, and do not take a return for a word of your own.
pub fn sayOne(connection: Connection, io: Io) void {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().sayOne(io);
}

/// Where the peer is sent to now. A client's address can change while it is connected.
pub fn address(connection: Connection, io: Io) Io.net.IpAddress {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).peerAddress().*;
}

/// When a datagram of the peer's came last, by the clock `awake`: one that is the peer's beyond doubt, so a stranger's or a
/// copy of an old one is none. For a program that has something better to do with a player who was silent for five seconds
/// than to wait for the idle time. A peer that has nothing to say is silent too: `Tuning.keep_alive` has it answer.
pub fn heardAt(connection: Connection, io: Io) time.Instant {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).heardAt();
}

/// Whether the peer is known to be where it sends from. It always is once the handshake is done. Before that a server's
/// connection exists only where it took early data, and its client may have written another's address on its packets, unless
/// it brought a token: a list of allowed addresses says nothing of such a one yet.
pub fn isAddressProven(connection: Connection, io: Io) bool {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).isAddressProven();
}

/// The address of the socket the connection goes by now, or went by last. Its port alone says something where the socket is on the
/// unspecified address, as the system chooses the rest with each datagram.
pub fn localAddress(connection: Connection, io: Io) Io.net.IpAddress {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return guard.value().localAddress();
}

/// Goes over to another network, a client's connection does, with its streams and datagrams, and returns once it has. The
/// server is asked by the new way first, and everything goes on by the old one until its answer came, so a match does not
/// pause where both work. The server follows with the next packet.
///
/// For a program that hears from its system that the network changed, `.system`, or that knows better than the routes, as
/// where the Wi-Fi is there and leads nowhere: `.interface`. Without a call `Options.roams` notices.
///
/// `Unanswered` where nothing came back by the new way for three seconds, or three probe timeouts if that is longer, while
/// the old one works: all is as it was. While neither works it goes on trying, until one does or the connection ends by its
/// idle time.
/// Where the wait is canceled the connection still tries, and `moves` says what came of it.
pub fn move(connection: Connection, io: Io, way: options_of.Way) Hub.MoveError!void {
    return connection.hub.move(io, connection.link, way);
}

/// How often a connection went another way, wrapping, and the last time. Null before the first.
pub const Moves = struct { count: u32, last: ?Link.Move };

/// Whether the peer is at another address now, or this end went over to another socket or to the address its server prefers.
/// A server's connection hears of its client's once it is proven to be there. To wait for the next, give `wait` the count:
/// `.{ .moved = count }`.
pub fn moves(connection: Connection, io: Io) Moves {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return .{ .count = guard.value().moves, .last = guard.value().move };
}

/// What was agreed in the handshake: the protocol, the cipher and who the peer is, `pin` where it is known by its raw
/// public key. It answers until `deinit`, however the connection ended, and what it lends lasts as long.
///
/// On a connection the program was given early there is nothing to say before the handshake is done, and to ask is a mistake
/// of the program's, which stops it: `early` is `going` as long.
pub fn info(connection: Connection, io: Io) Handshaking.Info {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).info() orelse aegis.assert.never("the program asks once the handshake is done");
}

/// The version of QUIC the connection goes on in. Before the handshake is done it may still change.
pub fn version(connection: Connection, io: Io) wire.SpokenVersion {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).version();
}

/// The peer's own certificate, DER, where the options said `keep_peer_leaf`. Its key signed the handshake, and its chain
/// passed what the options asked for: with `verify = .none` nothing checked it, and anybody may have made it. Null for a peer
/// that proved none: a raw public key, a resumed session, a client without one. Lent until `deinit`.
pub fn peerLeaf(connection: Connection, io: Io) ?[]const u8 {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).peerLeaf();
}

/// Whether the server asked for a certificate, at either end.
pub fn certificateRequested(connection: Connection, io: Io) bool {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).certificateRequested();
}

/// How early data stands: `none` on a connection without any, `going` while the handshake goes on, and then whether the
/// server took it. Where a connection ends while it goes, nobody knows whether the server acted on what came.
pub fn early(connection: Connection, io: Io) Machine.Early {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).early();
}

/// Waits until both ends know that the handshake is done. For a server that took early data it is the proof that its client
/// is there, and what came was not a copy: whatever changes something waits for it.
pub fn confirmed(connection: Connection, io: Io) (Io.Cancelable || Closed)!void {
    var guard = try connection.link.core.acquire(io);
    defer guard.deinit(io);
    return connection.waitFor(&guard, io, .confirmed);
}

// Streams.

pub const OpenError = Io.Cancelable || TryOpenError;
pub const TryOpenError = Closed || std.mem.Allocator.Error;

/// Opens a stream, and waits where the peer allows no more now. The peer hears of it with its first bytes.
///
/// ```
/// const stream = try connection.open(io, .{ .early = true }); // may come twice: the caller says that is harmless
/// ```
///
/// With `early` it does not wait for the handshake on a connection that was made with that word. Where the server does not
/// take it every call on it is `error.EarlyRejected`: the server did nothing with what was written, so the same can go on a
/// new stream. Nothing here sends it again. Where the connection ends before that is known it is `ConnectionClosed`, as for
/// any other stream, and the server may have acted.
pub fn open(connection: Connection, io: Io, opening: options_of.Opening) OpenError!Stream {
    var guard = try connection.link.core.acquire(io);
    defer guard.deinit(io);
    while (true) {
        if (try connection.openOne(&guard, opening)) |stream| return stream;
        try connection.waitFor(&guard, io, .{ .more_streams = opening.direction });
    }
}

/// `open` that does not wait: null where the peer allows no more now.
pub fn tryOpen(connection: Connection, io: Io, opening: options_of.Opening) TryOpenError!?Stream {
    const opened, const is_blocked = blk: {
        var guard = connection.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        const opened = try connection.openOne(&guard, opening);
        break :blk .{ opened, opened == null and machineOf(&guard).isControlDue() };
    };
    // The peer is told that it holds this end back.
    if (is_blocked) connection.wake(io);
    return opened;
}

/// Whether no stream that goes both ways is left: each is over both ways, the peer has what was finished or never will,
/// and the program let go of it. A server that answers requests ends a connection nobody uses by it, and not by the last
/// answer it wrote, which may still be on its way; `wait` for `settled` ends when it comes to that. Streams that go one way
/// do not count.
pub fn isSettled(connection: Connection, io: Io) bool {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).isSettled();
}

/// How many bytes written the peer has not acknowledged yet, of all streams, those let go of among them: 0 once it has all.
/// While no stream is anybody's any more this tells one that still takes the last of them from one that is gone, as `held`
/// of a `Stream` does of one.
pub fn held(connection: Connection, io: Io) u64 {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).heldInAll();
}

/// How many more streams the peer allows now. 0 once nothing new can be sent, and before the handshake is done.
pub fn openable(connection: Connection, io: Io, direction: Direction) u64 {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).openable(direction);
}

fn openOne(connection: Connection, guard: *Link.Guarded.Guard, opening: options_of.Opening) TryOpenError!?Stream {
    const machine = machineOf(guard);
    const said = if (opening.early) machine.openEarly(opening.direction) else machine.open(opening.direction);
    const id = said catch |err| switch (err) {
        error.StreamLimitReached => return null,
        else => |other| return other,
    };
    machine.hold(id) catch aegis.assert.never("the stream was opened just now");
    if (opening.direction == .bidirectional) machine.follow(id) catch aegis.assert.never("the stream is held, and goes both ways");
    return connection.streamOf(guard, id);
}

/// Waits for a stream the peer opens. They come in the order they were opened. One that nobody takes counts against what
/// the peer may open.
pub fn accept(connection: Connection, io: Io, direction: Direction) (Io.Cancelable || Closed)!Stream {
    var guard = try connection.link.core.acquire(io);
    defer guard.deinit(io);
    while (true) {
        if (connection.acceptOne(&guard, io, direction)) |stream| return stream;
        try connection.waitFor(&guard, io, .{ .opened = direction });
    }
}

/// `accept` that does not wait: null where there is none now.
pub fn tryAccept(connection: Connection, io: Io, direction: Direction) Closed!?Stream {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    if (connection.acceptOne(&guard, io, direction)) |stream| return stream;
    return if (guard.value().ending != null) error.ConnectionClosed else null;
}

fn acceptOne(connection: Connection, guard: *Link.Guarded.Guard, io: Io, direction: Direction) ?Stream {
    const core = guard.value();
    const accepted = core.accepted.getPtr(direction);
    if (accepted.* == core.opened.get(direction)) return null;
    defer accepted.* += 1;
    const opener: wire.Role = if (connection.link.arrival == null) .server else .client;
    const id: wire.StreamId = .init(opener, direction, @intCast(accepted.*)); // safe: below a limit of 2^60
    machineOf(guard).follow(id) catch aegis.assert.never("the stream is held, and the peer sends on it");
    core.noteListed(io);
    return connection.streamOf(guard, id);
}

/// What there is of a stream both ways.
pub const Which = Machine.Which;

/// `Stream.prioritize` by a stream's id, for a protocol whose peer names streams by it, as HTTP/3's PRIORITY_UPDATE does: one
/// the program let go of with data still to go, or that nobody accepted yet, is set too. `Which` says where it does not come
/// to that. The id is of a stream both ways that the peer opens; anything else is the program's mistake.
///
/// `ConnectionClosed` once the connection is over. After `finish` it works on, as what was finished still goes.
pub fn prioritize(connection: Connection, io: Io, id: wire.StreamId, urgency: Urgency, shares: bool) Closed!Which {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).prioritizeTheirs(id, urgency, shares);
}

/// What `prioritize` says of a stream both ways, without setting anything, and of one of this end's too: whether it is there,
/// over, to come, or past what may be opened. For a datagram of HTTP/3's (RFC 9297), which names the stream it belongs to. It
/// answers after the connection closed, too. Whoever has the stream's handle learns more by `Stream.fate`.
pub fn which(connection: Connection, io: Io, id: wire.StreamId) Which {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).which(id);
}

/// The next stream with something to read, for a loop that looks after many: bytes, the end or a reset. It does not wait;
/// `wait` does, for `any_readable`. Only streams that `open` or `accept` gave come of it.
///
/// Each is given once for what came, and once more after it was read empty and more came. So take what there is, until
/// `tryRead` says `empty`, or keep in mind that there is more: a stream whose bytes are left where they are, to hold its
/// peer back, is not given again until then, but where it is reset. Null where there is none now.
pub fn nextReadable(connection: Connection, io: Io) ?Stream {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return connection.streamOf(&guard, machineOf(&guard).nextReadable() orelse return null);
}

fn streamOf(connection: Connection, guard: *Link.Guarded.Guard, id: wire.StreamId) Stream {
    const is_early = machineOf(guard).isEarly(id) catch aegis.assert.never("the stream is there");
    return .{ .hub = connection.hub, .link = connection.link, .id = id, .early = is_early };
}

// Datagrams.

pub const SendDatagramError = Machine.SendDatagramError;
/// How a datagram is to go, for a program with a table of them: one for each kind it sends.
pub const DatagramOptions = Datagrams.Options;

/// The largest datagram that can be sent now. 0 where the peer takes none.
///
/// It follows the size of packets the path is known to carry, so it may become larger, and smaller again. What fits 1200
/// bytes always goes. One that was accepted goes, whatever this says later.
pub fn maxDatagram(connection: Connection, io: Io) usize {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).maxDatagram();
}

/// Queues a copy of `bytes` as a datagram and has it sent: once, or not at all. It never waits for the peer.
pub fn sendDatagram(connection: Connection, io: Io, bytes: []const u8, options: DatagramOptions) SendDatagramError!void {
    try connection.queueDatagram(io, bytes, options);
    connection.wake(io);
}

/// `sendDatagram` for a program that sends many connections' datagrams at once: it goes with the next `Outbox.add` of this
/// connection, or with whatever is sent before. Nothing is woken for it: without that `add` it waits until the connection
/// sends for another reason, as to acknowledge what came, and where its `expires` runs out first it never goes.
pub fn queueDatagram(connection: Connection, io: Io, bytes: []const u8, options: DatagramOptions) SendDatagramError!void {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).sendDatagram(clock.now(io), bytes, options);
}

/// `sendDatagram` of one whose bytes are those of `parts`, one part after another: a header and what it is about, which need
/// not be copied together first.
pub fn sendDatagramParts(connection: Connection, io: Io, parts: []const []const u8, options: DatagramOptions) SendDatagramError!void {
    {
        var guard = connection.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        try machineOf(&guard).sendDatagramParts(clock.now(io), parts, options);
    }
    connection.wake(io);
}

/// How many datagrams never went because the queue was full, `Tuning.datagrams.outgoing` long: each time either the oldest of
/// the least urgent, or the new one where all that waited were more urgent. A task that alone sends knows by it whether it
/// pushed one out, without a report.
pub fn crowdedOut(connection: Connection, io: Io) u64 {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).crowdedOut();
}

/// How many datagrams that came gave way to newer ones before the program took them: at most `Tuning.datagrams.incoming`
/// wait.
pub fn overflowed(connection: Connection, io: Io) u64 {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).overflowed();
}

/// A datagram that came.
pub const Received = struct {
    /// In the caller's buffer.
    bytes: []u8,
    /// When it reached the socket, by the clock `awake`.
    at: time.Instant,
};

/// Copies datagrams that have come to `into`, oldest first, their bytes one after another in `buffer`, and returns those.
/// It does not wait. As many as there are and fit: one that does not fit in the whole of `buffer` is dropped.
pub fn takeDatagrams(connection: Connection, io: Io, into: []Received, buffer: []u8) []Received {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const machine = machineOf(&guard);
    var count: usize = 0;
    var used: usize = 0;
    while (count < into.len) {
        const len = machine.nextDatagramLen() orelse break;
        if (len > buffer.len - used and used > 0) break;
        const came = machine.readDatagram() orelse break;
        if (len > buffer.len) continue;
        const bytes = buffer[used..][0..len];
        @memcpy(bytes, came.bytes);
        into[count] = .{ .bytes = bytes, .at = came.at };
        count += 1;
        used += len;
    }
    return into[0..count];
}

/// Waits for the next datagram. The rest of one that is larger than `buffer` is lost: with room for the largest the peer
/// may send, none is.
pub fn receiveDatagram(connection: Connection, io: Io, buffer: []u8) (Io.Cancelable || Closed)!Received {
    var guard = try connection.link.core.acquire(io);
    defer guard.deinit(io);
    while (true) {
        if (machineOf(&guard).readDatagram()) |came| {
            const bytes = buffer[0..@min(buffer.len, came.bytes.len)];
            @memcpy(bytes, came.bytes[0..bytes.len]);
            return .{ .bytes = bytes, .at = came.at };
        }
        try connection.waitFor(&guard, io, .datagrams);
    }
}

/// What became of a datagram that was sent with a number.
pub const Report = Datagrams.Report;

/// Moves what became of datagrams that were sent with a number to `into`, oldest first, and returns those. It does not
/// wait: a program reads them once a tick.
pub fn takeReports(connection: Connection, io: Io, into: []Report) []Report {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return into[0..machineOf(&guard).readReports(into)];
}

/// How fast it goes now, for a program that chooses how much it sends.
pub fn sending(connection: Connection, io: Io) Machine.Sending {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return machineOf(&guard).sending();
}

/// Changes the keys as soon as that is allowed. It happens by itself before a cipher's limit.
pub fn updateKeys(connection: Connection, io: Io) void {
    {
        var guard = connection.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        machineOf(&guard).updateKeys();
    }
    connection.wake(io);
}

/// Writes an event of the program's own into the connection's trace, `Tuning.qlog`, as `qlog.Trace.note` says. Nothing
/// without one.
pub fn note(connection: Connection, io: Io, comptime name: []const u8, data: anytype) void {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    machineOf(&guard).note(clock.now(io), name, data);
}

// The end.

/// Ends the connection now, with a code of the program's and words for a person, of which 128 bytes are kept. What was
/// not sent is dropped: of a client's that is not `confirmed`, it may be the last of the handshake, and the server's
/// `accept` fails then.
pub fn close(connection: Connection, io: Io, code: u62, reason: []const u8) void {
    {
        var guard = connection.link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        machineOf(&guard).close(clock.now(io), code, reason);
        guard.value().hear(io);
    }
    connection.wake(io);
}

/// Ends the connection once the peer has everything of the streams that were finished, and the datagrams have gone, and
/// waits for that: `timeout` at most. Nothing new can be sent meanwhile.
pub fn finish(connection: Connection, io: Io, code: u62, reason: []const u8, timeout: time.Span) Io.Cancelable!void {
    {
        var guard = try connection.link.core.acquire(io);
        defer guard.deinit(io);
        machineOf(&guard).finish(clock.now(io), code, reason, timeout);
        guard.value().hear(io);
        // Whoever would open or write is told that it is too late.
        guard.value().wakeAll(io, null);
    }
    connection.wake(io);
    return connection.closed(io);
}

/// Waits until the connection is over, whoever ends it.
pub fn closed(connection: Connection, io: Io) Io.Cancelable!void {
    var guard = try connection.link.core.acquire(io);
    defer guard.deinit(io);
    return connection.waitFor(&guard, io, .closed) catch |err| switch (err) {
        error.ConnectionClosed => aegis.assert.never("that is what is waited for"),
        error.Canceled => |canceled| return canceled,
    };
}

/// Why the connection is over. Null while it is not.
pub fn ending(connection: Connection, io: Io) ?Lifetime.Ending {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    return guard.value().ending;
}

/// Copies the words it was closed with, by whichever end, to `into`. For a person; anybody may have written them.
pub fn closeReason(connection: Connection, io: Io, into: *[Lifetime.max_reason]u8) []const u8 {
    var guard = connection.link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const words = machineOf(&guard).closeReason();
    @memcpy(into[0..words.len], words);
    return into[0..words.len];
}
