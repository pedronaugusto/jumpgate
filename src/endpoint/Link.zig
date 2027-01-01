//! One connection as an endpoint has it: the connection itself behind its lock, the tasks that wait on it, and its places
//! in the endpoint's tables. It is counted: the endpoint's table has one share, the program's handle one, and whoever
//! works on it for a moment one.
//!
//! Locks are taken in one order: the endpoint's table, a connection, then an inbox or the schedule. None is held while the
//! system is called.
const std = @import("std");
const aegis = @import("aegis");
const Trace = @import("../qlog/Trace.zig");
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const list = @import("../connection/list.zig");
const Lifetime = @import("../connection/Lifetime.zig");
const Machine = @import("../connection/Connection.zig");
const Dispatch = @import("../dispatch/Dispatch.zig");
const Batch = @import("Batch.zig");
const Door = @import("Door.zig");
const Inbox = @import("Inbox.zig");
const Schedule = @import("Schedule.zig");
const Tokens = @import("Tokens.zig");
const Allocator = std.mem.Allocator;
const Direction = wire.Direction;
const Instant = time.Instant;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const StreamId = wire.StreamId;

/// Whose task the connection's datagrams are taken by.
const Phase = enum(u8) {
    /// The one that runs the handshake.
    shaking,
    /// That one still, though the program has the connection already: a client's whose data goes early.
    early,
    /// The receiving one.
    running,
};

/// How a stream stood when somebody looked at it, as `Stream.changedSince` puts it. `early`: whether it was opened early.
/// Where the server takes none of that the ids begin anew, and the id alone would be another stream's.
pub const Seen = struct { stream: StreamId, early: bool, since: Machine.Fate };

/// What a task can wait for. Most are of a state: each of those holds for as long as the call it is about would not come
/// back empty, not only once. `changed`, `said` and `moved` are of news: they hold where something is otherwise than what
/// the caller saw, which it looks at before the wait, and so never twice for one thing.
pub const Wanted = union(enum) {
    /// `take` and `tryRead` have something: data, the end, a reset, or that this end stopped the stream.
    readable: StreamId,
    /// `nextReadable` has a stream.
    any_readable,
    /// `tryWrite` takes something, or says that the stream has ended.
    writable: StreamId,
    /// A stream does not stand as `Stream.fate` said: the peer has all of what was finished, gave up its half or does not
    /// want the other, all of what it sends has come, or this end ended something. Bytes that come or go are none of it.
    /// `Stream.changedSince` makes it.
    changed: Seen,
    /// `tryAccept` has a stream.
    opened: Direction,
    /// `tryOpen` opens one.
    more_streams: Direction,
    /// `takeDatagrams` has some.
    datagrams,
    /// `takeReports` has some.
    reports,
    /// Both ends know that the handshake is done.
    confirmed,
    /// `isSettled`: no stream that goes both ways is left.
    settled,
    /// Somebody called `say` or `sayOne` since `word` gave this count.
    said: u32,
    /// The connection went another way since `moves` gave this count.
    moved: u32,
    /// Private: a call of `move` came to its end since this count.
    tried: u32,
    /// The connection is over. Without this among them, that ends the wait with an error.
    closed,
};

/// How far a connection's first datagrams are.
pub const Sent = enum(u8) {
    nothing,
    /// The first are in the hands of the sending task, which hears what the system says of them.
    first,
    /// Some were not refused.
    some,
};

/// Which of the endpoint's rows of clients one stands in.
pub const Row = enum {
    /// It waits for `accept`, and has proven its address.
    proven,
    /// It waits for `accept`, and has not.
    unproven,
    /// Its handshake goes on. The one whose client has been silent longest is the first.
    shaking,
};

const Waiter = struct {
    place: list.Link(Waiter) = .{},
    wanted: []const Wanted,
    wake: aegis.Condition = .init(),
    /// Whether it was chosen to hear a word that is for one task, and has not returned with it.
    is_chosen: bool = false,

    fn concerns(waiter: *const Waiter, what: Wanted) bool {
        for (waiter.wanted) |wanted| if (std.meta.eql(what, wanted)) return true;
        return false;
    }

    /// Whether a word was said since the count it saw.
    fn missed(waiter: *const Waiter, word: u32) bool {
        for (waiter.wanted) |wanted| if (wanted == .said and wanted.said != word) return true;
        return false;
    }
};

/// The size of packet every path carries.
const least_packet = @import("../connection/PacketSize.zig").least;
/// How many sockets a connection has at once: the one in use, the one it left, and one that is tried. A server's has the one
/// its client came by and that of the address it prefers.
const max_doors = 4;

/// A change of the way: the peer's address and this end's, before and after.
pub const Move = struct {
    peer_before: IpAddress,
    peer: IpAddress,
    local_before: IpAddress,
    local: IpAddress,
};

/// The connection and what belongs behind its lock.
pub const Core = struct {
    /// Made once the program has said how.
    machine: ?*Machine = null,
    waiters: list.List(Waiter, "place") = .{},
    /// The peer's streams the program was given, and those it could be given.
    accepted: std.enums.EnumArray(Direction, u64) = .initFill(0),
    opened: std.enums.EnumArray(Direction, u64) = .initFill(0),
    is_connected: bool = false,
    /// Whether early data goes, or went.
    has_early: bool = false,
    /// How often all streams were gone at once, as the server took no early data. The ids begin anew then, so whoever waits
    /// for one looks what it has.
    era: u32 = 0,
    /// When the client is to have shown that it is there, where the program has its connection already.
    confirm_by: ?Instant = null,
    /// How often the program said something of its own, from 0 again after the last number.
    word: u32 = 0,
    /// The endpoint's sockets it uses, by the numbers it knows them by, with a share in each.
    doors: [max_doors]?*Door = @splat(null),
    /// Where this end was when the connection was over. From then on it has no socket.
    last_local: ?IpAddress = null,
    /// How often it went another way, and the last time; and how many calls of `move` came to their end.
    moves: u32 = 0,
    move: ?Move = null,
    tries: u32 = 0,
    /// Where a client's program keeps what its servers give it, until it lets go of the connection.
    tokens: ?Kept = null,
    /// Why the connection is over, once it is.
    ending: ?Lifetime.Ending = null,
    /// What the endpoint's table was told: whether the handshake is confirmed, and for which id of the peer's.
    is_told: bool = false,
    told: wire.ConnectionId = .empty,
    /// Whether there was no stream both ways when it was looked at last.
    was_settled: bool = true,

    /// `server`: where it was dialled.
    const Kept = struct { store: *Tokens, server: IpAddress };

    /// Has those that wait for `what` look again, or everybody for null.
    pub fn wakeAll(core: *Core, io: Io, what: ?Wanted) void {
        var next = core.waiters.first;
        while (next) |waiter| : (next = @TypeOf(core.waiters).following(waiter)) {
            if (what == null or waiter.concerns(what.?)) waiter.wake.signal(io);
        }
    }

    /// Has those look again that saw a stream stand otherwise than it does now, and nobody else.
    pub fn wakeChanged(core: *Core, io: Io, id: StreamId) void {
        var next = core.waiters.first;
        while (next) |waiter| : (next = @TypeOf(core.waiters).following(waiter)) {
            for (waiter.wanted) |wanted| {
                if (wanted == .changed and wanted.changed.stream == id and core.holds(wanted)) waiter.wake.signal(io);
            }
        }
    }

    /// Counts a word of the program's own, and wakes those that wait for one.
    pub fn say(core: *Core, io: Io) void {
        core.word +%= 1;
        var next = core.waiters.first;
        while (next) |waiter| : (next = @TypeOf(core.waiters).following(waiter)) {
            if (waiter.missed(core.word)) waiter.wake.signal(io);
        }
    }

    /// Counts a word of the program's own, and wakes the first of those that wait for one and were not chosen for another.
    pub fn sayOne(core: *Core, io: Io) void {
        core.word +%= 1;
        core.choose(io);
    }

    /// One that looked after the word was said has seen what it is about, so it is passed over: `missed` is of the count
    /// each saw.
    fn choose(core: *Core, io: Io) void {
        var next = core.waiters.first;
        while (next) |waiter| : (next = @TypeOf(core.waiters).following(waiter)) {
            if (waiter.is_chosen or !waiter.missed(core.word)) continue;
            waiter.is_chosen = true;
            return waiter.wake.signal(io);
        }
    }

    /// The place of the first of them that holds now.
    fn firstHeld(core: *const Core, wanted: []const Wanted) ?usize {
        for (wanted, 0..) |one, i| if (core.holds(one)) return i;
        return null;
    }

    /// A call of the program's may have given `nextReadable` one more: whoever waits for that hears of it.
    pub fn noteListed(core: *Core, io: Io) void {
        const machine = core.machine orelse return;
        if (machine.wasListed()) core.wakeAll(io, .any_readable);
    }

    fn holds(core: *const Core, wanted: Wanted) bool {
        const machine = core.machine orelse aegis.assert.never("the program gets a connection once it is made");
        return switch (wanted) {
            .readable => |id| machine.isReadable(id) catch |err| isRefused(err),
            .any_readable => machine.hasReadable(),
            // Where nothing new can be sent the call says so, until the connection is over and the wait does.
            .writable => |id| if (machine.isOpen()) machine.isWritable(id) catch |err| isRefused(err) else core.ending == null,
            .changed => |*seen| !std.meta.eql(fateOf(machine, seen), seen.since),
            .opened => |direction| core.accepted.get(direction) < core.opened.get(direction),
            .more_streams => |direction| if (machine.isOpen()) machine.openable(direction) > 0 else core.ending == null,
            .datagrams => machine.hasDatagrams(),
            .reports => machine.hasReports(),
            .confirmed => machine.isConfirmed(),
            .settled => machine.isSettled(),
            .said => |seen| core.word != seen,
            .moved => |seen| core.moves != seen,
            .tried => |seen| core.tries != seen,
            .closed => core.ending != null,
        };
    }

    /// How the stream somebody looked at stands now. Of one the server did not take there is nothing, whatever has its id.
    fn fateOf(machine: *const Machine, seen: *const Seen) Machine.Fate {
        if (seen.early and machine.early() == .refused) return .gone;
        return machine.fate(seen.stream) catch |err| switch (err) {
            error.UnknownStream => .gone,
        };
    }

    /// A call about the stream has an error to say, so there is nothing to wait for: it does not go that way, or another task
    /// let go of it.
    fn isRefused(err: Machine.AskError) bool {
        return switch (err) {
            error.UnknownStream, error.WrongDirection => true,
        };
    }

    /// The place of the first of them that names a stream by its id alone. `changed` knows whether its stream is gone.
    fn firstNamed(wanted: []const Wanted) ?usize {
        for (wanted, 0..) |one, i| switch (one) {
            .readable, .writable => return i,
            .any_readable, .changed, .opened, .more_streams, .datagrams, .reports, .confirmed, .settled, .said, .moved, .tried, .closed => {},
        };
        return null;
    }

    /// When the handshake is to end that no task runs any more. Null where it has, or one does.
    fn overdueAt(core: *const Core) ?Instant {
        const machine = core.machine orelse return null;
        return if (machine.isConfirmed()) null else core.confirm_by;
    }

    /// Has the connection tell of credit and of leave to open streams, which it does where somebody wants them. Returns
    /// whether the peer is to hear that it holds this end back.
    fn prepare(core: *Core, wanted: []const Wanted) bool {
        const machine = core.machine orelse aegis.assert.never("the program gets a connection once it is made");
        for (wanted) |one| switch (one) {
            .writable => |id| machine.wantCredit(id) catch aegis.assert.never("it would hold, and nobody wait"),
            .more_streams => |direction| machine.wantStreams(direction),
            .readable, .any_readable, .changed, .opened, .datagrams, .reports, .confirmed, .settled, .said, .moved, .tried, .closed => {},
        };
        return machine.isControlDue();
    }

    /// Whether a batch takes datagrams by every socket the connection may send by now.
    fn isAdmitted(core: *const Core, batch: *Batch) bool {
        for (core.doors) |held| if (held) |door| {
            if (!batch.admits(door)) return false;
        };
        return true;
    }

    /// Hears what the connection has to say and wakes those it concerns.
    pub fn hear(core: *Core, io: Io) void {
        const machine = core.machine orelse return;
        while (machine.next()) |event| switch (event) {
            .early => |said| switch (said) {
                .ready => core.has_early = true,
                .taken => {},
                .refused => {
                    core.era +%= 1;
                    core.wakeAll(io, null);
                },
            },
            .connected => {
                core.is_connected = true;
                if (core.doors[machine.socketInUse()]) |door| door.prove();
            },
            .confirmed => core.wakeAll(io, .confirmed),
            .token => if (core.tokens) |*kept| {
                const token = machine.newToken() orelse aegis.assert.never("the server gave one just now");
                kept.store.put(io, &kept.server, machine.version(), token);
            },
            .closed => |ending| {
                core.ending = ending;
                core.wakeAll(io, null);
            },
            .opened => |id| {
                // Held from the start, so that one nobody takes counts against the peer.
                machine.hold(id) catch aegis.assert.never("the stream was opened just now");
                core.opened.getPtr(id.direction()).* += 1;
                core.wakeAll(io, .{ .opened = id.direction() });
            },
            .more_streams => |direction| core.wakeAll(io, .{ .more_streams = direction }),
            .readable => |id| {
                core.wakeReader(io, id);
                core.wakeChanged(io, id);
            },
            .writable => |id| core.wakeAll(io, .{ .writable = id }),
            .reset => |said| {
                core.wakeReader(io, said.stream);
                core.wakeChanged(io, said.stream);
            },
            .stopped => |said| {
                core.wakeAll(io, .{ .writable = said.stream });
                core.wakeChanged(io, said.stream);
            },
            .finished => |id| core.wakeChanged(io, id),
            .datagrams => core.wakeAll(io, .datagrams),
            .reports => core.wakeAll(io, .reports),
            .moved => |moved| core.noteMove(io, &moved),
            .stayed => core.endTry(io),
        };
        // The last stream leaves without an event: by an ACK, or as the program lets go of it.
        const is_settled = machine.isSettled();
        if (is_settled and !core.was_settled) core.wakeAll(io, .settled);
        core.was_settled = is_settled;
    }

    fn noteMove(core: *Core, io: Io, moved: *const Machine.Event.Moved) void {
        const now = core.doors[moved.to.via] orelse aegis.assert.never("the socket in use is held");
        now.prove();
        core.move = .{
            .peer_before = moved.from.address,
            .peer = moved.to.address,
            // It is held for a while after the connection left it, longer than an event waits.
            .local_before = if (core.doors[moved.from.via]) |door| door.socket.address else now.socket.address,
            .local = now.socket.address,
        };
        core.wakeAll(io, .{ .moved = core.moves });
        core.moves +%= 1;
        if (moved.from.via != moved.to.via) core.endTry(io);
    }

    fn endTry(core: *Core, io: Io) void {
        core.wakeAll(io, .{ .tried = core.tries });
        core.tries +%= 1;
    }

    /// The number the connection knows a socket by. Null where it does not use it.
    pub fn numberOf(core: *const Core, door: *const Door) ?u8 {
        for (core.doors, 0..) |held, number| if (held == door) return @intCast(number); // safe: there are four
        return null;
    }

    /// Takes the caller's share in a socket, and gives it a number.
    pub fn hold(core: *Core, door: *Door) u8 {
        _ = core.letGo();
        for (&core.doors, 0..) |*held, number| {
            if (held.* != null) continue;
            held.* = door;
            return @intCast(number); // safe: there are four
        }
        aegis.assert.never("a connection uses three at most");
    }

    /// Gives up the sockets the connection does not use any more: all of them once it is over, however long the program keeps
    /// it. Returns whether there were any.
    fn letGo(core: *Core) bool {
        const machine = core.machine orelse return false;
        const is_over = machine.isOver();
        if (is_over and core.last_local == null) core.last_local = core.localAddress();
        var has_any = false;
        for (&core.doors, 0..) |*held, number| {
            const door = held.* orelse continue;
            if (!is_over and machine.uses(@intCast(number))) continue; // safe: there are four
            held.* = null;
            door.release();
            has_any = true;
        }
        return has_any;
    }

    /// The address of the socket in use, or of the last one there was.
    pub fn localAddress(core: *const Core) IpAddress {
        if (core.last_local) |address| return address;
        const machine = core.machine orelse aegis.assert.never("the program gets a connection once it is made");
        const door = core.doors[machine.socketInUse()] orelse aegis.assert.never("the socket in use is held");
        return door.socket.address;
    }

    fn wakeReader(core: *Core, io: Io, id: StreamId) void {
        core.wakeAll(io, .{ .readable = id });
        core.wakeAll(io, .any_readable);
    }

    /// Whether the endpoint's table is to be told something, or asked for an id.
    fn hasNews(core: *const Core) bool {
        const machine = core.machine orelse return false;
        if (!machine.isConfirmed()) return false;
        return !core.is_told or !core.told.eql(machine.peerId()) or machine.wantsId() or machine.hasGoneId() or machine.wantsToken();
    }
};

pub const Guarded = aegis.BlockingGuarded(Core);

gpa: Allocator,
/// Where the peer was when the connection began. Where it is now the connection knows.
address: IpAddress,
/// The largest packets the program lets it send, where a socket can.
packet_ceiling: u16 = least_packet,
/// The socket it began by. It has a share in it until its handshake is over: after that this is only to be compared.
begun_by: *Door,
/// The client's first packet, for one that came.
arrival: ?Dispatch.Arrival,
/// Of one that this end began: whether a datagram of it has gone. The sending task keeps it, and a tick that sends for it.
sent: aegis.Atomic(Sent) = .init(.nothing),
phase: aegis.Atomic(Phase) = .init(.shaking),
inbox: Inbox = .{},
core: Guarded = .init(.{}),
/// Its place in the schedule, with the count of its shares.
node: Schedule.Node = .{},
/// Behind the lock of the endpoint's table: its entry, its place among all, and that in one of the rows, with the moment it
/// came into it.
entry: Dispatch.Entry = .{},
place: list.Link(Link) = .{},
standing: list.Link(Link) = .{},
row: ?Row = null,
since: Instant = .epoch,
/// Whether its handshake is to make room for a client that waits.
is_yielding: bool = false,
/// The program's handle's: the task that runs the rest of a client's handshake, where that began early.
rest: ?Io.Future(void) = null,
/// A client's trace, until another attempt has it. Whoever holds a share before the program has the link sets it.
trace: ?*Trace = null,

const Link = @This();

/// Makes one with one share, which goes by `door`.
pub fn create(gpa: Allocator, address: *const IpAddress, arrival: ?*const Dispatch.Arrival, door: *Door) Allocator.Error!*Link {
    const link = try gpa.create(Link);
    door.retain();
    link.* = .{
        .gpa = gpa,
        .address = address.*,
        .begun_by = door,
        .arrival = if (arrival) |there| there.* else null,
        .core = .init(.{ .doors = .{ door, null, null, null } }),
    };
    return link;
}

pub fn fromNode(node: *Schedule.Node) *Link {
    return @alignCast(@fieldParentPtr("node", node));
}

pub fn fromEntry(entry: *Dispatch.Entry) *Link {
    return @alignCast(@fieldParentPtr("entry", entry));
}

pub fn retain(link: *Link) void {
    _ = link.node.shares.fetchAddWrapping(.fromRaw(1), .monotonic);
}

/// Gives a share back. The last one takes the connection with it.
pub fn release(link: *Link) void {
    if (link.node.shares.fetchSubWrapping(.fromRaw(1), .acq_rel).compare(.fromRaw(1)) == .gt) return;
    const gpa = link.gpa;
    const core = link.core.teardown();
    aegis.assert.invariant(core.waiters.first == null, "no task waits on a connection nobody has");
    // Nobody makes the attempt its trace is kept for. Of any other end the trace may be the program's again by now.
    if (link.trace) |trace| if (core.ending) |ending| if (ending == .other_version) trace.giveUp();
    if (core.machine) |machine| {
        machine.deinit();
        gpa.destroy(machine);
    }
    for (core.doors) |held| if (held) |door| door.release();
    link.inbox.deinit(gpa);
    gpa.destroy(link);
}

/// Whether the handshake is over and the receiving task hands the connection its datagrams.
pub fn isRunning(link: *const Link) bool {
    return link.phase.load(.acquire) == .running;
}

/// Whether the program may have the connection though a task still runs its handshake.
fn isShared(link: *const Link) bool {
    return link.phase.load(.acquire) != .shaking;
}

/// The program gets the connection before its handshake is done.
pub fn shareEarly(link: *Link) void {
    link.phase.store(.early, .release);
}

/// The task that ran the handshake is done with it. False where datagrams wait that it has to take first.
pub fn run(link: *Link, io: Io) bool {
    if (!link.inbox.close(io)) return false;
    link.phase.store(.running, .release);
    return true;
}

/// Gives the connection a datagram that came by `door`, or leaves it to the task that runs the handshake. Returns whether
/// the endpoint's table is to be told something.
pub fn receive(link: *Link, io: Io, now: Instant, door: *const Door, from: *const IpAddress, mark: wire.Mark, datagram: []u8) bool {
    if (!link.isRunning()) {
        // Nobody moves before the handshake is done (RFC 9000 §9).
        if (door != link.begun_by or !from.eql(&link.address)) return false;
        // `closed` where the handshake ended between the two.
        if (link.inbox.put(io, link.gpa, mark, datagram) != .closed) return false;
    }
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const core = guard.value();
    const machine = core.machine orelse return false;
    // One it does not use any more.
    const via = core.numberOf(door) orelse return false;
    machine.receive(now, via, from, mark, datagram);
    core.hear(io);
    return core.hasNews();
}

/// Tells the endpoint's table, whose lock is held, what is new: that the handshake is confirmed, the token by which the peer
/// ends the connection now, and the ids it gave up. The peer has others in their place, and a client a token for the next
/// connection from where it is. Returns whether there was anything.
/// Without memory the peer's reset goes unheard, and the connection ends by its idle time, or it has an id less for now.
pub fn tell(link: *Link, io: Io, now: Instant, dispatch: *Dispatch) Allocator.Error!bool {
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const core = guard.value();
    if (!core.hasNews()) return false;
    const machine = core.machine.?;
    const is_new_peer_id = !core.is_told or !core.told.eql(machine.peerId());
    core.is_told = true;
    core.told = machine.peerId().*;
    dispatch.settle(&link.entry);
    if (machine.wantsToken()) {
        var token: [Dispatch.token_len]u8 = undefined;
        dispatch.addressToken(now, machine.peerAddress(), machine.version(), &token);
        machine.giveToken(&token);
    }
    if (is_new_peer_id) try dispatch.watch(link.gpa, &link.entry, machine.peerResetToken());
    while (machine.takeGoneId()) |id| dispatch.withdraw(&link.entry, &id);
    while (machine.wantsId()) {
        const id = try dispatch.assignMore(link.gpa, &link.entry);
        machine.giveId(&id, &dispatch.resetToken(&id));
    }
    return true;
}

/// Where the program has what the server at the link's address gives it kept. Before the connection is made.
pub fn keepTokens(link: *Link, io: Io, store: *Tokens) void {
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().tokens = .{ .store = store, .server = link.address };
}

/// The program lets go of the connection, and nothing it lent is used any more.
pub fn part(link: *Link, io: Io) void {
    if (link.rest) |*rest| rest.cancel(io);
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().tokens = null;
}

/// The socket the connection goes by, only to be compared: it has no share in it. Null once the connection is over.
pub fn doorInUse(link: *Link, io: Io) ?*const Door {
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const core = guard.value();
    const machine = core.machine orelse aegis.assert.never("a connection that looks for another was made");
    return core.doors[machine.socketInUse()];
}

/// Has the connection, whose lock is held, try to go by `door`, which is not the one in use, and takes the caller's share in
/// that. After an error the share is given back.
pub fn goBy(link: *const Link, core: *Core, now: Instant, door: *Door, why: Machine.Trial) Machine.MoveError!void {
    const machine = core.machine orelse aegis.assert.never("a connection that looks for another was made");
    const abilities = door.abilitiesFor(machine.peerAddress());
    const number = if (core.numberOf(door)) |known| blk: {
        // It has one share, and tries that socket anew.
        door.release();
        break :blk known;
    } else core.hold(door);
    // Where it did not come to that the connection does not use it, and lets go of it.
    defer _ = core.letGo();
    return machine.move(now, &.{
        .number = number,
        .packet_ceiling = if (abilities.is_unfragmented) link.packet_ceiling else least_packet,
        .marks = abilities.marks,
    }, why);
}

/// What `serve` did.
pub const Served = enum {
    /// It has nothing more to send now.
    done,
    /// The task that runs its handshake is at it, and calls `Schedule.ready` after.
    busy,
    /// The batch has no room.
    full,
    /// The connection is over: its places are to be given up.
    over,
    /// The connection has no answer and wants another socket.
    stranded,
};

/// The connection for the sending task. Null where the task that runs its handshake has it.
fn acquireToSend(link: *Link, io: Io) ?Guarded.Guard {
    // A signature takes long: the sending task does not wait for one. Where the program uses the connection meanwhile it may
    // be that which has the lock, for a moment, and nobody says when.
    return if (link.isShared()) link.core.acquireUncancelable(io) else link.core.tryAcquire();
}

/// The system says that nothing can go to the peer: `Connection.noRoute`. Where a task has the connection just now, the next
/// datagram says it again. It is looked at again after, so that whoever waits hears of it and its places are given up.
pub fn noRoute(link: *Link, io: Io, now: Instant, schedule: *Schedule) void {
    var guard = link.acquireToSend(io) orelse return;
    defer guard.deinit(io);
    const machine = guard.value().machine orelse return;
    machine.noRoute(now);
    if (machine.isOver()) schedule.ready(io, &link.node);
}

/// Whether that ended the connection.
pub fn hasNoRoute(link: *Link, io: Io) bool {
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const ending = guard.value().ending orelse return false;
    return ending == .no_route;
}

/// The version the server said it speaks, where the connection ended for that.
pub fn otherVersion(link: *Link, io: Io) ?wire.SpokenVersion {
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const ending = guard.value().ending orelse return null;
    return switch (ending) {
        .other_version => |version| version,
        else => null,
    };
}

/// Does what time brings about, and writes what the connection has to send to `batch`.
pub fn serve(link: *Link, io: Io, now: Instant, batch: *Batch, schedule: *Schedule) Served {
    var guard = link.acquireToSend(io) orelse return .busy;
    defer guard.deinit(io);
    const core = guard.value();
    const machine = core.machine orelse return .done;
    schedule.begin(io, &link.node);
    if (time.isPast(machine.deadline(), now)) machine.expire(now);
    if (time.isPast(core.overdueAt(), now)) {
        core.confirm_by = null;
        machine.close(now, 0, "the handshake was given up");
    }
    // An empty one takes all it may have.
    const is_full = !core.isAdmitted(batch) or while (batch.slot()) |slot| {
        const outgoing = machine.send(now, slot) orelse break false;
        const door = core.doors[outgoing.via] orelse aegis.assert.never("a connection sends by the sockets it has");
        batch.commit(door, outgoing.bytes.len, &outgoing.to, outgoing.mark);
    } else true;
    core.hear(io);
    if (core.ending != null and !link.isRunning()) link.inbox.poke(io);
    // The endpoint may close one that nobody else has.
    if (core.letGo()) schedule.call(io);
    if (machine.isOver()) return .over;
    schedule.settle(io, &link.node, time.earliest(machine.deadline(), core.overdueAt()));
    if (is_full) return .full;
    return if (machine.wantsWay()) .stranded else .done;
}

pub const WaitError = Io.Cancelable || error{ ConnectionClosed, Timeout };

/// Waits until one of `wanted` holds, and returns the place of the first that does, at once where one does already. What
/// came before the connection closed goes before the error. The guard is let go meanwhile, and held again after, with nothing
/// changed since the look. Where the server takes no early data meanwhile it is the first that names a stream: that one is
/// gone.
pub fn wait(link: *Link, guard: *Guarded.Guard, io: Io, schedule: *Schedule, wanted: []const Wanted, timeout: Io.Timeout) WaitError!usize {
    if (guard.value().firstHeld(wanted)) |place| return place;
    const ends_at = timeout.toDeadline(io);
    const era = guard.value().era;
    var waiter: Waiter = .{ .wanted = wanted };
    guard.value().waiters.append(&waiter);
    defer {
        guard.value().waiters.remove(&waiter);
        // It leaves for another reason than the word it was chosen for: that is another's now.
        if (waiter.is_chosen) guard.value().choose(io);
    }
    while (true) {
        if (guard.value().ending != null) return error.ConnectionClosed;
        if (guard.value().prepare(wanted)) schedule.ready(io, &link.node);
        const is_late = if (guard.wait(&waiter.wake, io, ends_at)) false else |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout => true,
            error.WaiterLimit => aegis.assert.never("the condition has one waiter"),
        };
        // It may have come in the last moment.
        if (guard.value().firstHeld(wanted)) |place| {
            if (wanted[place] == .said) waiter.is_chosen = false;
            return place;
        }
        if (guard.value().era != era) if (Core.firstNamed(wanted)) |place| return place;
        if (is_late) return error.Timeout;
    }
}

/// `wait` for one thing, however long it takes.
pub fn waitFor(link: *Link, guard: *Guarded.Guard, io: Io, schedule: *Schedule, wanted: Wanted) (Io.Cancelable || error{ConnectionClosed})!void {
    _ = link.wait(guard, io, schedule, &.{wanted}, .none) catch |err| switch (err) {
        error.Timeout => aegis.assert.never("the wait has no end"),
        else => |other| return other,
    };
}
