//! What an endpoint is made of: its socket, the table of its connections and its two tasks. One task receives and hands
//! each datagram to its connection; the other sends what the connections have to send, and sleeps until the next deadline.
//! Where a client's connections go over to another network there is another socket for them, with a task that receives; and
//! where a server prefers another address than the one its clients came to.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const list = @import("../connection/list.zig");
const Machine = @import("../connection/Connection.zig");
const PacketSize = @import("../connection/PacketSize.zig");
const Common = @import("../dispatch/Common.zig");
const Dispatch = @import("../dispatch/Dispatch.zig");
const Ahead = @import("Ahead.zig");
const Batch = @import("Batch.zig");
const Foreign = @import("Foreign.zig");
const Inbox = @import("Inbox.zig");
const Link = @import("Link.zig");
const Schedule = @import("Schedule.zig");
const clock = @import("clock.zig");
const Door = @import("Door.zig");
const Intake = @import("Intake.zig");
const control = @import("control.zig");
const inlet = @import("inlet.zig");
const options_of = @import("options.zig");
const system = @import("system.zig");
const Tokens = @import("Tokens.zig");
const Allocator = std.mem.Allocator;
const Instant = time.Instant;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Options = options_of.Options;
/// What a connection says of the other address.
const Offer = @import("../connection/Options.zig").Preferred;
const Abilities = options_of.Abilities;
const Handshake = options_of.Handshake;
const Span = time.Span;

const max_receive_batch = Intake.max_batch;
/// How many sockets an endpoint has at once. Each connection that changes its network may need one of its own, but all that
/// look for a way at the same time share one.
const max_doors = 8;
/// So long after it was opened a socket on the system's routes is as good as a fresh one.
const sharing: Span = .literal("3s");
/// How often one connection may fill the batch before the others have their turn.
const max_turns = 4;
/// How long the receiving task lets the system recover, and how many errors in a row that std has no name for mean that the
/// socket is no good.
const recovery: Span = .literal("10ms");
const max_strange = 10;
/// How long a handshake goes on in any case though its client does not take it further. After that it makes room where
/// others wait: a client that is there has answered by then.
const grace: Span = .literal("3s");
/// The same for one from an address that has its share, while a client of another waits: time for a flight that was lost to
/// go again.
const short_grace: Span = .literal("1s");
/// How long a client waits before a handshake makes room for it, and how often that is looked at. A program that is never
/// short of tasks is back at `accept` sooner.
const queueing: Span = .literal("50ms");
/// How many clients that wait are looked at before the table's lock is let go, so that datagrams are not kept waiting.
const max_looks = 64;
/// How long a client that was passed over is not looked at again, by a task that takes one. Whoever only asks whether any
/// waits goes on from there for longer, `queueing`: were it to begin anew as often, it would not come to the end of a long
/// row.
const sweeping: Span = .literal("10ms");

/// How long the sending task tries to send what a tick left, where no later tick comes, and how much later one's has to be
/// for the older to be dropped for it: a tick of several batches is one.
const max_tries = 50;
const next_tick: Span = .literal("5ms");

const Links = list.List(Link, "place");
const Rests = list.List(Batch.Rest, "place");
const Standing = list.List(Link, "standing");

/// Behind the table's lock.
const Table = struct {
    dispatch: Dispatch,
    /// Early data whose clients have not come yet.
    ahead: Ahead,
    /// The endpoint's sockets, the oldest first.
    intakes: aegis.bounded.Array(*Intake, max_doors) = .init,
    /// Where clients are asked to go.
    preferred: ?Preferred = null,
    links: Links = .{},
    rows: std.enums.EnumArray(Link.Row, Standing) = .initFill(.{}),
    sweeps: std.enums.EnumArray(Link.Row, Sweep) = .initFill(.{}),
    /// Counts the clients that were taken: each fourth goes by its age, whether it has a token or not.
    turn: u2 = 0,
    /// How many handshakes were asked to make room whose tasks have not come for another client yet, and when the last was.
    asked: usize = 0,
    asked_at: Instant = .epoch,
    /// When it was last looked at whether any is to, and how many did.
    looked_at: Instant = .epoch,
    displaced: u64 = 0,
    /// Whether no connection begins any more.
    is_closed: bool = false,
    /// Whether that is because the socket is no good.
    is_broken: bool = false,
    /// Datagrams that were lost here: cut by the system, or without memory for them.
    lost: u64 = 0,
    /// Datagrams the system did not send.
    refused: u64 = 0,
    /// Datagrams that were another endpoint's of the group.
    handed: u64 = 0,

    /// The endpoint has a share in its socket.
    const Preferred = struct { door: *Door, ip4: ?Io.net.Ip4Address, ip6: ?Io.net.Ip6Address };

    /// Asks the client of a connection that has its first id to go to the address that is preferred, with an id for that.
    /// The connection has a share in the socket there. Null where the client came to it, or there is none.
    fn offer(table: *Table, gpa: Allocator, io: Io, link: *Link, packet_ceiling: u16) Allocator.Error!?Offer {
        const preferred = if (table.preferred) |*there| there else return null;
        const door = preferred.door;
        if (door == link.begun_by or door.health.load(.monotonic) == .broken) return null;
        const id = try table.dispatch.assignMore(gpa, &link.entry);
        const abilities = door.abilitiesFor(&link.address);
        door.retain();
        var guard = link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        return .{
            .told = .{ .ip4 = preferred.ip4, .ip6 = preferred.ip6, .connection_id = id, .reset_token = table.dispatch.resetToken(&id) },
            .way = .{
                .number = guard.value().hold(door),
                .packet_ceiling = if (abilities.is_unfragmented) packet_ceiling else PacketSize.least,
                .marks = abilities.marks,
            },
        };
    }

    /// The endpoint's own socket for what another of the group received by `door`: that on the group's port, or that of the
    /// address it prefers. Null where that failed, or it prefers none.
    fn ownFor(table: *Table, door: *const Door) ?*Door {
        if (!door.is_common) return if (table.preferred) |*there| there.door else null;
        const first = &table.intakes.items()[0].door;
        return if (first.health.load(.monotonic) == .broken) null else first;
    }

    /// The socket a new connection begins by: the last of those on the system's routes that a connection has come through by.
    /// The first of all is one of them. Null where each is broken.
    fn mainDoor(table: *Table) ?*Door {
        var index = table.intakes.len();
        while (index > 0) {
            index -= 1;
            const door = &table.intakes.items()[index].door;
            if (door.is_common and door.health.load(.monotonic) == .proven) return door;
        }
        return null;
    }

    /// A socket on the system's routes that was opened a moment ago, and that is not `other`.
    fn freshDoor(table: *Table, now: Instant, other: ?*const Door) ?*Door {
        for (table.intakes.items()) |intake| {
            const door = &intake.door;
            const is_fresh = time.between(door.opened_at, now).compare(sharing) == .lt;
            if (door != other and door.is_common and is_fresh and door.health.load(.monotonic) != .broken) return door;
        }
        return null;
    }

    fn stand(table: *Table, link: *Link, row: Link.Row, now: Instant) void {
        aegis.assert.invariant(link.row == null, "a client stands in one row");
        link.row = row;
        link.since = now;
        table.rows.getPtr(row).append(link);
    }

    /// Takes a client out of the row it is in, if it is in one.
    fn unstand(table: *Table, link: *Link) void {
        const row = link.row orelse return;
        const sweep = table.sweeps.getPtr(row);
        if (sweep.passed == link) sweep.passed = link.standing.previous;
        table.rows.getPtr(row).remove(link);
        link.row = null;
    }

    /// How far a row was looked through for a client whose address has less than its share.
    const Sweep = struct {
        /// It and all before it were passed over.
        passed: ?*Link = null,
        began: Instant = .epoch,
        /// Whether it came to such a client or to the end, so that it may begin again.
        is_done: bool = true,
    };

    const Look = union(enum) {
        client: *Link,
        none,
        /// So many were looked at that others are to have the lock first. The next look goes on from there.
        further,
    };

    /// The first in a row whose address has less than its share of the handshakes now. Whom it passes over it does not look
    /// at again for a moment, so many clients of one address cost a look each, and not one for each client that is taken.
    fn look(table: *Table, row: Link.Row, now: Instant, again_after: Span) Look {
        const sweep = table.sweeps.getPtr(row);
        if (sweep.is_done and time.between(sweep.began, now).compare(again_after) != .lt) {
            sweep.* = .{ .began = now, .is_done = false };
        }
        var next = if (sweep.passed) |link| Standing.following(link) else table.rows.getPtrConst(row).first;
        for (0..max_looks) |_| {
            const link = next orelse {
                sweep.is_done = true;
                return .none;
            };
            if (!table.dispatch.hasItsShare(&link.entry)) {
                sweep.is_done = true;
                return .{ .client = link };
            }
            sweep.passed = link;
            next = Standing.following(link);
        }
        sweep.is_done = false;
        return .further;
    }

    /// Whether clients without a token are passed over: one with a token waits, and they have a quarter of the handshakes.
    fn arePassedOver(table: *const Table) bool {
        return table.rows.getPtrConst(.proven).first != null and table.dispatch.haveStrangersTheirShare();
    }

    /// The client that is taken next: the first whose address has less than its share of the handshakes now. Those that have
    /// proven their address go before the others, but for each fourth that is taken, which is the older of the two.
    ///
    /// Only where no such client waits is it the first of all, so that no task is idle. While others wait an address has its
    /// share and no more, however many of its clients wait and whatever they do.
    fn nextClient(table: *Table, now: Instant) Look {
        const proven = table.look(.proven, now, sweeping);
        if (proven == .further or (proven == .client and table.turn != 0)) return proven;
        const unproven: Look = if (table.arePassedOver()) .none else table.look(.unproven, now, sweeping);
        if (unproven == .further) return .further;
        const found = earlier(clientOf(proven), clientOf(unproven)) orelse
            table.rows.getPtrConst(.proven).first orelse
            table.rows.getPtrConst(.unproven).first orelse return .none;
        return .{ .client = found };
    }

    fn clientOf(seen: Look) ?*Link {
        return switch (seen) {
            .client => |link| link,
            .none, .further => null,
        };
    }

    fn earlier(a: ?*Link, b: ?*Link) ?*Link {
        const one = a orelse return b;
        const other = b orelse return a;
        return if (other.since.compare(one.since) == .lt) other else one;
    }

    /// Whom a handshake makes room for, and whose it is then: a client of any address, or one of an address that has its
    /// share. For that one nobody is ended but another of such an address.
    const Whose = enum { anybody, crowded };

    /// The handshake that makes room next: one from an address that has its share, or else the one whose client has been
    /// silent longest. Each only if it was silent for long enough.
    fn nextToYield(table: *const Table, now: Instant, whose: Whose) ?*Link {
        const least = if (whose == .anybody) short_grace else grace;
        var longest: ?*Link = null;
        var next = table.rows.getPtrConst(.shaking).first;
        while (next) |link| : (next = Standing.following(link)) {
            const silence = time.between(link.since, now);
            if (silence.compare(least) != .gt) break;
            if (table.dispatch.hasItsShare(&link.entry)) return link;
            if (longest == null and silence.compare(grace) == .gt) longest = link;
        }
        return if (whose == .anybody) longest else null;
    }

    /// How many clients have waited for a while, by whom room is made for: of so many looked at, from `first` on.
    fn countQueueing(table: *const Table, first: ?*Link, now: Instant, whose: Whose) usize {
        var many: usize = 0;
        var next = first;
        for (0..max_looks) |_| {
            const link = next orelse break;
            if (time.between(link.since, now).compare(queueing) != .gt) break;
            if (table.dispatch.hasItsShare(&link.entry) == (whose == .crowded)) many += 1;
            next = Standing.following(link);
        }
        return many;
    }

    /// Has handshakes with silent clients make room, where others wait and no task is free for them: as many as wait, less
    /// those that were asked and whose tasks are not back yet. One that never comes is waited for no longer than a client.
    fn makeRoom(table: *Table, io: Io, now: Instant) void {
        if (table.dispatch.idle > 0 or time.between(table.looked_at, now).compare(queueing) == .lt) return;
        var whose: Whose = .anybody;
        var many: usize = 0;
        for ([_]Link.Row{ .proven, .unproven }) |row| {
            if (row == .unproven and table.arePassedOver()) break;
            switch (table.look(row, now, queueing)) {
                .client => |link| many += table.countQueueing(link, now, .anybody),
                .none => {},
                // The next datagrams that come go on with it.
                .further => return,
            }
        }
        table.looked_at = now;
        if (many == 0) {
            whose = .crowded;
            for ([_]Link.Row{ .proven, .unproven }) |row| many += table.countQueueing(table.rows.getPtrConst(row).first, now, .crowded);
        }
        if (time.between(table.asked_at, now).compare(grace) == .gt) table.asked = 0;
        while (table.asked < many) {
            const link = table.nextToYield(now, whose) orelse return;
            table.unstand(link);
            link.is_yielding = true;
            link.inbox.poke(io);
            table.asked += 1;
            table.asked_at = now;
        }
    }
};

/// What an endpoint is among those of its port. As it is here for one alone.
pub const Place = struct {
    /// Its connections' ids begin with it. Below `size`.
    number: u8 = 0,
    size: u8 = 1,
    common: ?*Common = null,
    /// Whether the others are lent its socket, or it is lent one. The one that lends receives for all.
    role: Door.Role = .own,
};

gpa: Allocator,
/// Where it was bound, and what that first socket does that std does not know of.
address: IpAddress,
abilities: Abilities,
/// What its other sockets are made with, and whether its connections look for them.
interface: Io.net.Interface,
is_full_speed: bool,
receive_batch: u16,
is_serving: bool,
/// The versions clients are met in.
versions: wire.VersionOrder,
roams: bool,
/// Whether a socket may be nobody's any more.
note: aegis.Atomic(Door.Note) = .init(.none),
table: aegis.BlockingGuarded(Table),
/// A client came, and the last connection went.
arrived: aegis.Condition = .init(),
idle: aegis.Condition = .init(),
schedule: Schedule = .{},
foreign: Foreign,
/// The sending task's, and where the system said meanwhile that nothing of it can go.
outgoing: Batch,
barred: Batch.Barred = .{},
/// What the system had no room for while ticks were sent. The sending task sends it before all else. With a share in each.
behind: aegis.BlockingGuarded(Rests) = .init(.{}),
/// The sending one. Each socket has its receiving one.
tasks: Io.Group = .init,
/// All endpoints of the group by their numbers, this one among them. None for one alone.
siblings: []const *Hub = &.{},
patience: Span,

const Hub = @This();

pub const InitError = Allocator.Error || Io.RandomSecureError || Io.ConcurrentError;

/// Makes one that is alone on its port, and starts its tasks. The socket is its own from here on; after an error it is
/// still the caller's.
pub fn open(
    gpa: Allocator,
    io: Io,
    socket: Io.net.Socket,
    asked: *const system.Asked,
    options: *const Options,
    roams: bool,
) InitError!*Hub {
    const hub = try create(gpa, io, socket, asked, &.{}, options, roams);
    errdefer hub.free(io, .stays);
    errdefer hub.tasks.cancel(io);
    // The receiving one last: once it runs, connections may begin, and nothing fails after it.
    try hub.startSending(io);
    try hub.startReceiving(io);
    return hub;
}

/// Makes one that nothing runs for yet. The socket is its own from here on; after an error it is still the caller's.
/// `roams`: connections that have no answer get another, on the unspecified address.
pub fn create(
    gpa: Allocator,
    io: Io,
    socket: Io.net.Socket,
    asked: *const system.Asked,
    place: *const Place,
    options: *const Options,
    roams: bool,
) (Allocator.Error || Io.RandomSecureError)!*Hub {
    aegis.assert.invariant(options.versions.len > 0, "an endpoint speaks a version at least");
    const hub = try gpa.create(Hub);
    errdefer gpa.destroy(hub);
    const abilities = &asked.abilities;
    var outgoing: Batch = try .init(gpa, options.send_batch, abilities.segments);
    errdefer outgoing.deinit(gpa);
    var foreign: Foreign = try .init(gpa, options.foreign);
    errdefer foreign.deinit(gpa);
    var ahead: Ahead = try .init(gpa, options.is_serving);
    errdefer ahead.deinit(gpa);
    const intake: *Intake = try .create(gpa, .{
        .socket = socket,
        .asked = asked.*,
        .opened_at = clock.now(io),
        .is_common = true,
        .role = place.role,
        .health = .init(.proven),
        .note = &hub.note,
    }, options.receive_batch);
    errdefer intake.free(gpa);
    var random: [32 + Dispatch.secret_len]u8 = undefined;
    defer aegis.secret.wipe(&random);
    try io.randomSecure(&random);
    hub.* = .{
        .gpa = gpa,
        .address = socket.address,
        .abilities = abilities.*,
        .interface = options.interface,
        .is_full_speed = options.is_full_speed,
        .receive_batch = options.receive_batch,
        .is_serving = options.is_serving,
        .versions = options.versions,
        .roams = roams,
        .table = .init(.{ .dispatch = undefined, .ahead = ahead }),
        .foreign = foreign,
        .outgoing = outgoing,
        .patience = options.patience,
    };
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().dispatch.init(clock.now(io), &.{
        .seed = random[0..32].*,
        .secret = options.secret orelse random[32..],
        .wall = clock.wall(io),
        .number = place.number,
        .siblings = place.size,
        .common = place.common,
        .is_dealing = place.role == .lending,
        .is_serving = options.is_serving,
        .versions = options.versions,
        .limits = options.limits,
    });
    guard.value().intakes.append(intake) catch aegis.assert.never("the table is empty");
    return hub;
}

pub fn startSending(hub: *Hub, io: Io) Io.ConcurrentError!void {
    return hub.tasks.concurrent(io, sendAll, .{ hub, io });
}

/// From here on datagrams come, for the other endpoints of a group too: their sending tasks run. One whose socket is lent
/// has no such task.
pub fn startReceiving(hub: *Hub, io: Io) Io.ConcurrentError!void {
    const intake = blk: {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        break :blk guard.value().intakes.items()[0];
    };
    if (intake.door.role == .lent) return;
    return intake.task.concurrent(io, receiveAll, .{ hub, io, intake });
}

/// Whether `other` is this one, or of its group: they go together.
pub fn isWith(hub: *const Hub, other: *const Hub) bool {
    return hub == other or (hub.siblings.len > 0 and hub.siblings.ptr == other.siblings.ptr);
}

/// Closes what is open, tells the peers, stops the tasks and closes the sockets. The program has let go of every connection.
pub fn destroy(hub: *Hub, io: Io) void {
    aegis.assert.invariant(hub.siblings.len == 0, "the endpoints of a group go with it");
    const before = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(before);
    hub.stop(io);
    hub.farewell(io);
    hub.free(io, .closes);
}

/// Closes what is open, and stops the tasks. Others of its group may hand it datagrams until they have stopped as well.
/// Cancellation is blocked, here and for the two that follow.
pub fn stop(hub: *Hub, io: Io) void {
    hub.close(io, 0, "");
    hub.tasks.cancel(io);
    hub.stopReceiving(io);
}

/// Gives its memory back, and closes its sockets or leaves the one it began with to the caller. No task of the group runs,
/// and none of its batches has anything.
pub fn free(hub: *Hub, io: Io, first_socket: enum { closes, stays }) void {
    const gpa = hub.gpa;
    const table = hub.table.teardown();
    while (table.links.pop()) |link| {
        aegis.assert.invariant(link.node.shares.load(.acquire).eql(.fromRaw(1)), "connections are let go before their endpoint");
        table.dispatch.forget(&link.entry);
        hub.schedule.leave(io, &link.node);
        link.release();
    }
    table.dispatch.deinit(gpa);
    table.ahead.deinit(gpa);
    hub.schedule.deinit(gpa);
    hub.foreign.deinit(gpa);
    hub.outgoing.deinit(gpa);
    for (table.intakes.constItems()) |intake| if (first_socket == .closes) intake.close(io, gpa) else intake.free(gpa);
    gpa.destroy(hub);
}

/// Stops the receiving tasks. The sending one has stopped, so nobody opens a socket any more.
fn stopReceiving(hub: *Hub, io: Io) void {
    const intakes = blk: {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        break :blk guard.value().intakes;
    };
    for (intakes.constItems()) |intake| intake.task.cancel(io);
}

/// Sends what each connection has left to say, its end among it. The tasks have stopped, those of its group too, and what
/// the sending one had in its hands goes first: a connection that closed just before may have said so in there, and does
/// not say it again.
pub fn farewell(hub: *Hub, io: Io) void {
    const now = clock.now(io);
    const behind = hub.behind.teardown();
    while (behind.pop()) |rest| {
        defer rest.release();
        flushAll(io, &rest.in_hand);
        flushAll(io, &rest.waiting);
    }
    hub.flushLast(io);
    var next = hub.table.teardown().links.first;
    while (next) |link| : (next = Links.following(link)) {
        while (link.serve(io, now, &hub.outgoing, &hub.schedule) == .full) hub.flushLast(io);
    }
    hub.flushLast(io);
}

fn flushLast(hub: *Hub, io: Io) void {
    flushAll(io, &hub.outgoing);
}

fn flushAll(io: Io, batch: *Batch) void {
    // Nobody asks any more how many the system did not take.
    _ = batch.flush(io, null) catch |err| switch (err) {
        error.Canceled => aegis.assert.never("cancellation is blocked"),
    };
}

/// Sends the sending task's batch, and counts what the system did not take. No lock is held.
fn send(hub: *Hub, io: Io) Io.Cancelable!void {
    const before = io.swapCancelProtection(.unblocked);
    defer _ = io.swapCancelProtection(before);
    hub.countRefused(io, try hub.outgoing.flush(io, &hub.barred));
}

/// Sends a batch from a task that never waits for the socket: a tick of the program's. What the system has no room for goes
/// a moment later with the sending task, which may wait. To drop it would cost its connections more than a late packet
/// does: each would take the line for a full one, and send less. While any of it is behind, a later batch goes behind it as
/// well, so that no packet overtakes one of its own connection and the older is not taken for lost. Where the tick's task is
/// canceled the sending one has the rest too.
pub fn sendFromTick(hub: *Hub, io: Io, batch: *Batch, rest: *Batch.Rest) Io.Cancelable!void {
    defer batch.clear();
    if (batch.isEmpty()) return;
    var refused: usize = 0;
    var is_canceled = false;
    if (!hub.isBehind(io, rest)) {
        if (batch.flushNow(io)) |count| {
            refused = count;
        } else |err| switch (err) {
            error.Canceled => is_canceled = true,
        }
    }
    defer hub.countRefused(io, refused);
    if (batch.left() == 0) return if (is_canceled) error.Canceled else {};
    {
        var guard = hub.behind.acquireUncancelable(io);
        defer guard.deinit(io);
        refused += rest.hold(clock.now(io), batch);
        if (!rest.place.is_in) {
            rest.retain();
            guard.value().append(rest);
        }
    }
    hub.schedule.call(io);
    if (is_canceled) return error.Canceled;
}

fn isBehind(hub: *Hub, io: Io, rest: *const Batch.Rest) bool {
    var guard = hub.behind.acquireUncancelable(io);
    defer guard.deinit(io);
    return rest.isBehind();
}

/// Sends the answers to strangers. What does not go at once is dropped, so that those the endpoint has are received:
/// whoever wants an answer asks again.
fn sendAnswers(hub: *Hub, io: Io, answers: *Batch) Io.Cancelable!void {
    defer answers.clear();
    const refused = try answers.flushNow(io);
    hub.countRefused(io, refused + answers.left());
}

fn countRefused(hub: *Hub, io: Io, refused: usize) void {
    if (refused == 0) return;
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().refused += refused;
}

// The two tasks. Each hears once that it is to stop, and is told where it waits or sends, never in between: there the
// program's allocator is called, which may wait for a lock and keep that word to itself.

fn receiveAll(hub: *Hub, io: Io, intake: *Intake) Io.Cancelable!void {
    const before = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(before);
    var strange: usize = 0;
    while (true) {
        const outcome, const count = try receiveSome(io, intake);
        try hub.sortAll(io, intake, intake.messages[0..count]);
        strange = if (outcome == .strange) strange + 1 else 0;
        switch (outcome) {
            .fine => {},
            .strained, .strange => {
                if (strange == max_strange) return hub.lose(io, &intake.door);
                try recover(io);
            },
            .broken => return hub.lose(io, &intake.door),
        }
    }
}

fn receiveSome(io: Io, intake: *Intake) Io.Cancelable!inlet.Received {
    const before = io.swapCancelProtection(.unblocked);
    defer _ = io.swapCancelProtection(before);
    return inlet.receive(io, &intake.door.socket, intake.messages, intake.controls, intake.buffer);
}

fn recover(io: Io) Io.Cancelable!void {
    const before = io.swapCancelProtection(.unblocked);
    defer _ = io.swapCancelProtection(before);
    return io.sleep(recovery.toIoDuration(), .awake);
}

/// A socket is no good any more. Connections that can have another find out as they do of a network that is gone. Where they
/// cannot, and there is no other that works, the endpoint is over. One that serves meets nobody without the socket its
/// clients come by, and says so; those that went to the address it prefers go on. Whoever is lent the socket has lost it
/// too. One of a group with a socket of its own is that one's loss: the others meet its clients once the socket is closed,
/// as the system brings some there until then.
fn lose(hub: *Hub, io: Io, door: *Door) void {
    hub.giveUp(io, door);
    if (door.role != .lending) return;
    for (hub.siblings) |other| if (other != hub) other.giveUp(io, other.lentDoor(io));
}

/// The socket an endpoint began with that is another's.
fn lentDoor(hub: *Hub, io: Io) *Door {
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    for (guard.value().intakes.items()) |intake| if (intake.door.role == .lent) return &intake.door;
    aegis.assert.never("it stays for as long as the endpoint");
}

fn giveUp(hub: *Hub, io: Io, door: *Door) void {
    door.health.store(.broken, .monotonic);
    if (hub.roams) return;
    // Nobody may send by it as it is, and then no share comes back that says so.
    defer {
        hub.note.store(.idle, .release);
        hub.schedule.call(io);
    }
    if (!hub.hasWorkingDoor(io)) return hub.end(io, 0, "the socket failed", true);
    if (!hub.is_serving or !door.is_common) return;
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    hub.shut(io, guard.value());
    guard.value().is_broken = true;
}

fn hasWorkingDoor(hub: *Hub, io: Io) bool {
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    for (guard.value().intakes.constItems()) |intake| if (intake.door.health.load(.monotonic) != .broken) return true;
    return false;
}

/// Hands over what one call brought. Where a message may be several datagrams it is taken apart first.
fn sortAll(hub: *Hub, io: Io, intake: *Intake, messages: []Io.net.IncomingMessage) Io.Cancelable!void {
    const now = clock.now(io);
    const by: By = .{ .door = &intake.door, .own = &intake.door, .answers = &intake.answers };
    const pieces = intake.pieces;
    if (pieces.len == 0) {
        hub.sort(io, now, messages, by);
        return hub.sendAnswers(io, by.answers);
    }
    var many: usize = 0;
    for (messages) |*message| {
        var parts: inlet.Parts = .init(message);
        while (parts.next()) |datagram| {
            pieces[many] = datagram;
            many += 1;
            if (many < pieces.len) continue;
            hub.sort(io, now, pieces, by);
            try hub.sendAnswers(io, by.answers);
            many = 0;
        }
    }
    if (many == 0) return;
    hub.sort(io, now, pieces[0..many], by);
    return hub.sendAnswers(io, by.answers);
}

/// The socket datagrams came by, where strangers get their answers from too, and the room for these. `own`: the endpoint's
/// own at that address. Null where the socket is that of another endpoint of the group, which hands them over, until the
/// table says which of its own is meant, and after that where it has none there. `is_dealt`: whether that one gives it
/// clients to meet.
const By = struct {
    door: *Door,
    own: ?*Door,
    answers: *Batch,
    is_dealt: bool = false,

    /// Once `sort` has begun.
    fn ownDoor(by: By) *Door {
        return by.own orelse aegis.assert.never("the table said which it is");
    }

    /// The first `len` bytes of the room for answers go to `to`.
    fn answer(by: By, len: usize, to: *const IpAddress) void {
        aegis.assert.invariant(by.answers.admits(by.door), "answers go by one socket");
        by.answers.commit(by.door, len, to, .none);
    }
};

/// Whose a datagram is. A stray one may be another endpoint's of the group.
const Owner = union(enum) { nobody, link: *Link, sibling: u8, dealt: u8, stray };

/// Finds the connections of the datagrams under one lock, and hands them over under none of the table's.
///
/// What is handed over goes to the endpoint whose id it has, and stays there. Only a client goes on from one that meets
/// none any more, to one that does, and from that only where it stopped in the same moment: none begins again.
fn sort(hub: *Hub, io: Io, now: Instant, messages: []Io.net.IncomingMessage, came_by: By) void {
    var owners: [max_receive_batch]Owner = undefined;
    var by = came_by;
    {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        by.own = by.own orelse guard.value().ownFor(by.door);
        // It cannot be reached there, and has only clients to give to others.
        if (by.own == null and guard.value().dispatch.is_serving) return;
        hub.forgetStale(io, guard.value(), now);
        guard.value().makeRoom(io, now);
        for (messages, owners[0..messages.len]) |*message, *owner| owner.* = hub.ownerOf(io, guard.value(), now, message, by);
    }
    var at: usize = 0;
    while (at < messages.len) switch (owners[at]) {
        .nobody => at += 1,
        .link => |link| {
            hub.deliver(io, now, link, &messages[at], by);
            at += 1;
        },
        .sibling, .dealt => |number| {
            const first = at;
            while (at < messages.len and std.meta.eql(owners[at], owners[first])) at += 1;
            const is_dealt = owners[first] == .dealt;
            hub.siblings[number].sort(io, now, messages[first..at], .{ .door = by.door, .own = null, .answers = by.answers, .is_dealt = is_dealt });
        },
        .stray => {
            hub.sortStray(io, now, &messages[at], by);
            at += 1;
        },
    };
}

/// Takes a datagram no connection here has, to the endpoint of the group whose connection it says is gone. Where there is
/// none, its sender's own is gone, and is told so.
fn sortStray(hub: *Hub, io: Io, now: Instant, message: *Io.net.IncomingMessage, by: By) void {
    for (hub.siblings) |other| {
        if (other == hub) continue;
        const link, const own = other.endedBy(io, message.data, by.door) orelse continue;
        return other.deliver(io, now, link, message, .{ .door = by.door, .own = own, .answers = by.answers });
    }
    const slot = by.answers.slot() orelse aegis.assert.never("there is room for an answer to each datagram");
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const bytes = guard.value().dispatch.answerStray(message.data, slot[0..@sizeOf(Dispatch.Room)]) orelse return;
    by.answer(bytes.len, &message.from);
}

/// The connection a datagram says is gone, with a share in it, and the endpoint's own socket for what came by `door`.
fn endedBy(hub: *Hub, io: Io, datagram: []const u8, door: *const Door) ?struct { *Link, *Door } {
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const own = guard.value().ownFor(door) orelse return null;
    const link = Link.fromEntry(guard.value().dispatch.endedBy(datagram) orelse return null);
    link.retain();
    return .{ link, own };
}

fn ownerOf(hub: *Hub, io: Io, table: *Table, now: Instant, message: *Io.net.IncomingMessage, by: By) Owner {
    const slot = by.answers.slot() orelse aegis.assert.never("there is room for an answer to each datagram");
    if (message.flags.trunc) {
        table.lost += 1;
        return .nobody;
    }
    const room = slot[0..@sizeOf(Dispatch.Room)];
    const dispatch = &table.dispatch;
    const route = if (by.is_dealt) dispatch.routeDealt(now, &message.from, message.data, room) else dispatch.route(now, &message.from, message.data, room);
    switch (route) {
        .known => |entry| {
            // Its connections are at another address, or over.
            if (by.own == null) return .nobody;
            const link = Link.fromEntry(entry);
            if (hub.askAgain(io, table, now, link, &message.from, room)) |bytes| {
                by.answer(bytes.len, &message.from);
                return .nobody;
            }
            link.retain();
            return .{ .link = link };
        },
        .new => |*arrival| hub.meet(io, table, arrival, message, by) catch |err| switch (err) {
            error.OutOfMemory => table.lost += 1,
            error.Overtaken => table.dispatch.counts.refused += 1,
        },
        .ahead => |*first| table.ahead.keep(first, &message.from, control.markOf(message.control), message.data),
        .answer => |bytes| by.answer(bytes.len, &message.from),
        .sibling => |number| {
            table.handed += 1;
            return .{ .sibling = number };
        },
        .dealt => |number| {
            table.handed += 1;
            return .{ .dealt = number };
        },
        .stray => return .stray,
        .foreign => hub.foreign.put(io, &message.from, message.data),
        .dropped => {},
    }
    return .nobody;
}

/// Keeps a client's first packet until the program says what is to become of it.
fn meet(
    hub: *Hub,
    io: Io,
    table: *Table,
    arrival: *const Dispatch.Arrival,
    message: *const Io.net.IncomingMessage,
    by: By,
) Dispatch.AdmitError!void {
    const link = try Link.create(hub.gpa, &arrival.from, arrival, by.ownDoor());
    errdefer link.release();
    try hub.schedule.join(io, hub.gpa, &link.node);
    errdefer hub.schedule.leave(io, &link.node);
    try table.dispatch.admit(hub.gpa, &link.entry, arrival);
    table.links.append(link);
    table.stand(link, if (arrival.is_proven) .proven else .unproven, arrival.at);
    if (link.inbox.put(io, hub.gpa, control.markOf(message.control), message.data) != .taken) table.lost += 1;
    table.lost += table.ahead.handTo(io, hub.gpa, &arrival.destination, &arrival.from, &link.inbox);
    hub.arrived.signal(io);
}

/// A client without a token that still waits and sends again: where strangers press it is asked for one, as it would be if
/// it came now, and goes before them with it. Null for whatever else came.
fn askAgain(hub: *Hub, io: Io, table: *Table, now: Instant, link: *Link, from: *const IpAddress, room: *Dispatch.Room) ?[]const u8 {
    if (link.row != .unproven or !table.dispatch.isPressed() or !from.eql(&link.address)) return null;
    // A first flight of two datagrams is no second try.
    if (time.between(link.since, now).compare(queueing) != .gt) return null;
    const bytes = table.dispatch.retry(now, &link.arrival.?, room) orelse return null;
    hub.drop(io, table, link);
    return bytes;
}

/// Forgets the clients that waited too long.
fn forgetStale(hub: *Hub, io: Io, table: *Table, now: Instant) void {
    for ([_]Link.Row{ .proven, .unproven }) |row| {
        while (table.rows.getPtrConst(row).first) |link| {
            if (time.between(link.since, now).compare(hub.patience) != .gt) break;
            table.dispatch.counts.outwaited += 1;
            hub.drop(io, table, link);
        }
    }
}

/// Forgets a client no task has: its places, and the table's share in it.
fn drop(hub: *Hub, io: Io, table: *Table, link: *Link) void {
    table.unstand(link);
    table.dispatch.forget(&link.entry);
    table.links.remove(link);
    hub.schedule.leave(io, &link.node);
    link.release();
}

fn deliver(hub: *Hub, io: Io, now: Instant, link: *Link, message: *Io.net.IncomingMessage, by: By) void {
    defer link.release();
    if (link.receive(io, now, by.ownDoor(), &message.from, control.markOf(message.control), message.data)) hub.tell(io, link);
    hub.schedule.ready(io, &link.node);
}

/// Tells the table that a handshake is confirmed, that a connection ends by another token, or that it wants ids.
fn tell(hub: *Hub, io: Io, link: *Link) void {
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const table = guard.value();
    if (!link.place.is_in) return;
    const is_new = link.tell(io, clock.now(io), &table.dispatch) catch |err| switch (err) {
        error.OutOfMemory => blk: {
            table.lost += 1;
            break :blk true;
        },
    };
    if (is_new) table.unstand(link);
}

fn sendAll(hub: *Hub, io: Io) Io.Cancelable!void {
    const before = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(before);
    var nodes: [64]*Schedule.Node = undefined;
    while (true) {
        const due = try hub.nextDue(io, &nodes);
        defer for (due) |node| Link.fromNode(node).release();
        try hub.sendBehind(io);
        for (due) |node| try hub.serve(io, Link.fromNode(node));
        try hub.send(io);
        hub.endBarred(io, due);
        if (hub.note.load(.acquire) == .idle) hub.closeIdle(io);
    }
}

fn nextDue(hub: *Hub, io: Io, into: []*Schedule.Node) Io.Cancelable![]*Schedule.Node {
    const before = io.swapCancelProtection(.unblocked);
    defer _ = io.swapCancelProtection(before);
    return hub.schedule.next(io, into);
}

/// Ends each of these that this end began, where the system says of the first it sends that nothing can go to its server.
/// Whoever connects need not wait for a silence then. Of the others none ends by it: a way may be gone for a moment.
fn endBarred(hub: *Hub, io: Io, due: []const *Schedule.Node) void {
    defer hub.barred.clear();
    for (due) |node| {
        const link = Link.fromNode(node);
        if (hub.isRefused(link)) link.noRoute(io, clock.now(io), &hub.schedule);
    }
}

/// Whether the system refused the first datagrams of a connection of this end's, as nothing can go there. They have been
/// sent. Where they were not, that is noted for good.
fn isRefused(hub: *const Hub, link: *Link) bool {
    if (link.arrival != null or link.sent.load(.monotonic) != .first) return false;
    if (hub.barred.has(link.begun_by, &link.address)) return true;
    _ = link.sent.fetchMax(.some, .monotonic);
    return false;
}

/// Sends what the ticks of one outbox left. Those of another are next, after the connections that are due.
fn sendBehind(hub: *Hub, io: Io) Io.Cancelable!void {
    const rest, const is_last = blk: {
        var guard = hub.behind.acquireUncancelable(io);
        defer guard.deinit(io);
        const rest = guard.value().pop() orelse return;
        rest.hand();
        break :blk .{ rest, guard.value().first == null };
    };
    defer rest.release();
    if (!is_last) hub.schedule.call(io);
    const refused = hub.sendRest(io, rest) catch |err| switch (err) {
        error.Canceled => {
            hub.putBack(io, rest);
            return error.Canceled;
        },
    };
    hub.countRefused(io, refused + rest.in_hand.left());
    var guard = hub.behind.acquireUncancelable(io);
    defer guard.deinit(io);
    rest.in_hand.clear();
    rest.is_in_hand = false;
}

/// Sends what the task has in its hands of an outbox, as long as nothing later waits. Returns how many the system did not
/// take.
fn sendRest(hub: *Hub, io: Io, rest: *Batch.Rest) Io.Cancelable!usize {
    const before = io.swapCancelProtection(.unblocked);
    defer _ = io.swapCancelProtection(before);
    var refused: usize = 0;
    for (0..max_tries) |_| {
        refused += try rest.in_hand.flushNow(io);
        if (rest.in_hand.left() == 0 or hub.isOutdated(io, rest)) break;
        try io.sleep(Batch.pause.toIoDuration(), .awake);
    }
    return refused;
}

/// The endpoint closes while its task has some of an outbox in its hands: `farewell` sends that.
fn putBack(hub: *Hub, io: Io, rest: *Batch.Rest) void {
    var guard = hub.behind.acquireUncancelable(io);
    defer guard.deinit(io);
    if (rest.place.is_in) return;
    rest.retain();
    guard.value().append(rest);
}

/// Whether a later tick than the one in the sending task's hands waits.
fn isOutdated(hub: *Hub, io: Io, rest: *const Batch.Rest) bool {
    var guard = hub.behind.acquireUncancelable(io);
    defer guard.deinit(io);
    return !rest.waiting.isEmpty() and time.between(rest.in_hand_since, rest.since).compare(next_tick) != .lt;
}

/// The clock is read for each: between two of them a batch may have gone, which takes its time.
fn serve(hub: *Hub, io: Io, link: *Link) Io.Cancelable!void {
    for (0..max_turns) |_| {
        const before = hub.outgoing.many;
        const served = link.serve(io, clock.now(io), &hub.outgoing, &hub.schedule);
        if (hub.outgoing.many > before and link.sent.load(.monotonic) == .nothing) _ = link.sent.fetchMax(.first, .monotonic);
        switch (served) {
            .done, .busy => return,
            .full => {
                try hub.send(io);
                // The next batch may be refused, and says nothing of this one.
                _ = hub.isRefused(link);
            },
            .over => return hub.remove(io, link),
            .stranded => return hub.renew(io, link),
        }
    }
    hub.schedule.ready(io, &link.node);
}

/// Gives up a connection's places, and the table's share in it.
fn remove(hub: *Hub, io: Io, link: *Link) void {
    {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        const table = guard.value();
        if (!link.place.is_in) return;
        table.dispatch.forget(&link.entry);
        table.links.remove(link);
        table.unstand(link);
        if (table.links.first == null) hub.idle.broadcast(io);
    }
    hub.schedule.leave(io, &link.node);
    link.release();
}

// Other sockets.

/// A client's connection has no answer: it tries another socket.
fn renew(hub: *Hub, io: Io, link: *Link) Io.Cancelable!void {
    // Whatever comes of it, it is looked at again: it has something to send, or another moment to wait for.
    defer hub.schedule.ready(io, &link.node);
    const opened: ?*Door = hub.openFor(io, link) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => null,
    };
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const machine = guard.value().machine orelse aegis.assert.never("it said that it wants one");
    const now = clock.now(io);
    const door = opened orelse return machine.noWay(now);
    // An answer came meanwhile, or the program tries a way of its own.
    if (!machine.wantsWay()) return door.release();
    const has_begun = if (link.goBy(guard.value(), now, door, .silent)) true else |_| false;
    if (!has_begun) machine.noWay(now);
}

pub const OpenError = system.ConfineError || IpAddress.BindError || Allocator.Error || Io.ConcurrentError || Closed || error{
    /// The endpoint has eight sockets, and a connection for each.
    TooManySockets,
};

/// A socket that goes wherever the system's routes lead now, with a share in it that is the caller's.
fn openFor(hub: *Hub, io: Io, link: *Link) OpenError!*Door {
    const now = clock.now(io);
    const in_use = link.doorInUse(io);
    {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        if (guard.value().freshDoor(now, in_use)) |door| {
            door.retain();
            return door;
        }
    }
    return hub.openFree(io, hub.interface);
}

/// Opens a socket on the unspecified address.
fn openFree(hub: *Hub, io: Io, interface: Io.net.Interface) OpenError!*Door {
    const anywhere: IpAddress = switch (hub.address) {
        .ip4 => .{ .ip4 = .unspecified(0) },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    const socket = try anywhere.bind(io, .{ .mode = .dgram });
    return hub.addDoor(io, socket, interface, .{}, interface.index == hub.interface.index);
}

/// Begins to receive by another socket, which is the endpoint's from here on, after an error too. The share that is returned
/// is the caller's.
fn addDoor(hub: *Hub, io: Io, socket: Io.net.Socket, interface: Io.net.Interface, set_up: Abilities, is_common: bool) OpenError!*Door {
    const intake = try hub.addIntake(io, socket, interface, set_up, is_common);
    const door = &intake.door;
    intake.task.concurrent(io, receiveAll, .{ hub, io, intake }) catch |err| {
        // It goes as any that nobody has.
        door.health.store(.broken, .monotonic);
        door.release();
        hub.schedule.call(io);
        return err;
    };
    return door;
}

/// Puts a socket in the table, with a share for the caller. After an error it is closed.
fn addIntake(hub: *Hub, io: Io, socket: Io.net.Socket, interface: Io.net.Interface, set_up: Abilities, is_common: bool) OpenError!*Intake {
    errdefer socket.close(io);
    const asked = try system.prepare(io, &socket, interface, set_up, hub.is_full_speed);
    const intake: *Intake = try .create(hub.gpa, .{
        .socket = socket,
        .asked = asked,
        .opened_at = clock.now(io),
        // One that serves is reached at the socket it has, and begins its own connections there too.
        .is_common = is_common and !hub.is_serving,
        .health = .init(.untried),
        .note = &hub.note,
    }, hub.receive_batch);
    errdefer intake.free(hub.gpa);
    // Before it is in the table, where the sending task might take it for one that nobody has.
    intake.door.retain();
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const table = guard.value();
    try checkOpen(table);
    table.intakes.append(intake) catch |err| switch (err) {
        error.Full => return error.TooManySockets,
    };
    return intake;
}

/// Closes the sockets no connection has any more, but for the one the next would begin by.
///
/// A server's first has its place for good, as the others of a group ask for it there. Once it failed it is closed as well,
/// and only that: the system then brings clients to the others that share its port.
fn closeIdle(hub: *Hub, io: Io) void {
    hub.note.store(.none, .release);
    var idle: aegis.bounded.Array(*Intake, max_doors) = .init;
    var failed: ?Io.net.Socket = null;
    {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        const table = guard.value();
        const first = &table.intakes.items()[0].door;
        if (hub.is_serving and first.role == .own and first.isSpent()) {
            first.is_open = false;
            failed = first.socket;
        }
        const kept = table.mainDoor() orelse &table.intakes.items()[table.intakes.len() - 1].door;
        const least: usize = @intFromBool(hub.is_serving);
        var index = table.intakes.len();
        while (index > least) {
            index -= 1;
            const intake = table.intakes.constItems()[index];
            // What the others of the group send by stays for as long as they do.
            if (&intake.door == kept or intake.door.role != .own or !intake.door.isIdle()) continue;
            // Nobody else can come to it from here on.
            _ = table.intakes.remove(index) catch aegis.assert.never("the place is in the table");
            idle.append(intake) catch aegis.assert.never("there are no more of them");
        }
    }
    if (failed) |*socket| socket.close(io);
    for (idle.constItems()) |intake| intake.close(io, hub.gpa);
}

/// Begins to receive by a socket of the program's. After an error it is closed.
fn addGiven(hub: *Hub, io: Io, given: *const options_of.Given) OpenError!*Door {
    if (std.meta.activeTag(given.socket.address) != std.meta.activeTag(hub.address)) {
        given.socket.close(io);
        return error.AddressFamilyUnsupported;
    }
    return hub.addDoor(io, given.socket, .none, given.abilities, false);
}

pub const PreferError = OpenError || error{
    /// Clients cannot be told where to go: it is the unspecified address, or has port 0.
    InvalidAddress,
};

/// Has the clients that are taken from here on asked to go over to another socket, and returns where that is bound. The one
/// before stays for as long as a connection has it.
pub fn prefer(hub: *Hub, io: Io, preferred: *const options_of.Preferred) PreferError!IpAddress {
    aegis.assert.invariant(hub.is_serving, "an endpoint that prefers an address was made with `is_serving`");
    const is_told = canBeTold(preferred);
    const door = switch (preferred.own) {
        .address => |*address| blk: {
            if (!is_told) return error.InvalidAddress;
            if (std.meta.activeTag(address.*) != std.meta.activeTag(hub.address)) return error.AddressFamilyUnsupported;
            const socket = try address.bind(io, .{ .mode = .dgram });
            break :blk try hub.addDoor(io, socket, hub.interface, .{}, false);
        },
        .socket => |*given| blk: {
            if (!is_told) {
                given.socket.close(io);
                return error.InvalidAddress;
            }
            break :blk try hub.addGiven(io, given);
        },
    };
    const bound = door.socket.address;
    var next: Table.Preferred = .{ .door = door, .ip4 = preferred.ip4, .ip6 = preferred.ip6 };
    if (next.ip4 == null and next.ip6 == null) switch (bound) {
        .ip4 => |ip4| next.ip4 = ip4,
        .ip6 => |ip6| next.ip6 = ip6,
    };
    const before = blk: {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        const table = guard.value();
        const old = table.preferred;
        table.preferred = next;
        break :blk old;
    };
    if (before) |*old| {
        old.door.release();
        hub.schedule.call(io);
    }
    return bound;
}

/// Whether what clients are to be told is an address. The port of a socket the endpoint binds is known once it is bound.
fn canBeTold(preferred: *const options_of.Preferred) bool {
    if (preferred.ip4) |ip4| if (ip4.port == 0 or isUnspecified(&.{ .ip4 = ip4 })) return false;
    if (preferred.ip6) |ip6| if (ip6.port == 0 or isUnspecified(&.{ .ip6 = ip6 })) return false;
    if (preferred.ip4 != null or preferred.ip6 != null) return true;
    return switch (preferred.own) {
        .address => |*address| !isUnspecified(address),
        .socket => |*given| !isUnspecified(&given.socket.address),
    };
}

fn isUnspecified(address: *const IpAddress) bool {
    return switch (address.*) {
        inline else => |*there| std.mem.allEqual(u8, &there.bytes, 0),
    };
}

pub const MoveError = OpenError || Machine.MoveError || error{
    /// No answer came by the new way, and the old one works: the connection stays there.
    Unanswered,
};

/// Has a connection go over to another way, and returns once it has.
pub fn move(hub: *Hub, io: Io, link: *Link, way: options_of.Way) MoveError!void {
    const door = switch (way) {
        .system => try hub.openFor(io, link),
        .interface => |interface| try hub.openFree(io, interface),
        .socket => |*given| try hub.addGiven(io, given),
    };
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const core = guard.value();
    const machine = core.machine orelse aegis.assert.never("the connection was made");
    if (core.numberOf(door)) |known| if (known == machine.socketInUse()) {
        // It went there by itself just now.
        return door.release();
    };
    const number = blk: {
        // The sending task closes the socket where it is nobody's after an error.
        errdefer hub.schedule.call(io);
        try link.goBy(core, clock.now(io), door, .asked);
        hub.schedule.ready(io, &link.node);
        break :blk core.numberOf(door) orelse aegis.assert.never("it is tried now");
    };
    const seen = core.tries;
    try link.waitFor(&guard, io, &hub.schedule, .{ .tried = seen });
    if (machine.socketInUse() != number or core.doors[number] != door) return error.Unanswered;
}

/// Sends a datagram that is no connection's.
pub fn sendAlone(hub: *Hub, io: Io, to: *const IpAddress, bytes: []const u8) Io.net.Socket.SendError!void {
    const door = blk: {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        const table = guard.value();
        const door = table.mainDoor() orelse &table.intakes.items()[0].door;
        if (!door.is_open) return error.NetworkDown;
        door.retain();
        break :blk door;
    };
    defer door.release();
    return door.socket.send(io, to, bytes);
}

// Beginning.

pub const Closed = error{
    /// The endpoint was closed.
    EndpointClosed,
    /// Its socket is no good any more.
    SocketFailed,
};

fn checkOpen(table: *const Table) Closed!void {
    if (table.is_broken) return error.SocketFailed;
    if (table.is_closed) return error.EndpointClosed;
}

pub const ShakeError = Io.Cancelable || Closed || error{
    /// The peer or this end refused. `Handshake.failure` says why.
    HandshakeFailed,
    HandshakeTimedOut,
    /// A server's: its client was silent for three seconds while others waited and no task was free, or for one second where
    /// its address had its share of the handshakes. `Census.displaced` counts them.
    HandshakeDisplaced,
};
pub const BeginError = ShakeError || Machine.InitError || Io.RandomSecureError;
pub const ConnectError = BeginError || error{
    /// No answer can come from there: it has port 0, is the unspecified address, or is of another family than the socket.
    InvalidAddress,
    /// The system has no way there, as to an address of IPv6 without a network that has it, or lets nothing go there. It is
    /// said at once, of the first that was to go: another address of the server's may do. It can be a matter of a second, as
    /// while the machine changes its network, so a program that has no other address waits a moment and tries again.
    NetworkUnreachable,
};

/// Connects to a server, and returns when the handshake is done, or as soon as early data goes where that is asked for. The
/// share in the connection is the caller's.
pub fn connect(hub: *Hub, io: Io, address: *const IpAddress, options: *const options_of.Connect) ConnectError!*Link {
    const ends_at = clock.now(io).saturatingAdd(options.handshake.timeout);
    const other = switch (try hub.attempt(io, address, options, null)) {
        .connected => |link| return link,
        .other_version => |version| version,
    };
    // The trace is kept for the second, which may come to nothing before it has that.
    errdefer if (options.tuning.qlog) |trace| trace.giveUp();
    // Nothing of the first attempt is good for this one (RFC 9000 §6.2): it is another connection, with what is left of the
    // time.
    var again = options.*;
    again.handshake.timeout = time.between(clock.now(io), ends_at);
    return switch (try hub.attempt(io, address, &again, other)) {
        .connected => |link| link,
        .other_version => aegis.assert.never("an attempt that a server's list led to takes no other list"),
    };
}

/// What one attempt came to, where that is no error.
const Attempt = union(enum) {
    connected: *Link,
    /// The server does not speak the version the attempt was in, but this one.
    other_version: wire.SpokenVersion,
};

/// One attempt, in `after_negotiation` where a server's list led to it, and else in the version the client likes best.
fn attempt(
    hub: *Hub,
    io: Io,
    address: *const IpAddress,
    options: *const options_of.Connect,
    after_negotiation: ?wire.SpokenVersion,
) ConnectError!Attempt {
    if (options.handshake.failure) |failure| failure.* = .{};
    if (!canAnswer(&hub.address, address)) return error.InvalidAddress;
    const door = try hub.doorToBeginBy(io);
    defer door.release();
    var settings = try options.tuning.settings(io, &door.abilitiesFor(address));
    settings.roams = hub.roams;
    settings.versions = options.versions;
    if (options.versions.len == 0) return error.InvalidOptions;
    const original = after_negotiation orelse options.versions.items[0];
    const link = try Link.create(hub.gpa, address, null, door);
    link.packet_ceiling = options.tuning.packet_ceiling;
    var room: [Tokens.max_len]u8 = undefined;
    const token = if (options.tokens) |tokens| tokens.take(io, address, original, &room) orelse "" else "";
    if (options.tokens) |tokens| link.keepTokens(io, tokens);
    const local, const first = hub.enter(io, link) catch |err| {
        link.release();
        return err;
    };
    link.retain();
    errdefer {
        link.part(io);
        link.release();
    }
    try hub.begin(io, link, .{ .client = .{ .tls = options.tls, .early = options.early, .settings = settings, .address = link.address, .destination = first, .local_id = local, .token = token, .after_negotiation = after_negotiation } });
    link.trace = options.tuning.qlog;
    hub.shakeFirst(io, link, options) catch |err| {
        if (err != error.HandshakeFailed) return err;
        if (link.hasNoRoute(io)) return error.NetworkUnreachable;
        const version = link.otherVersion(io) orelse return err;
        link.trace = null;
        link.part(io);
        link.release();
        return .{ .other_version = version };
    };
    return .{ .connected = link };
}

/// Runs a client's handshake for as long as `connect` is to wait for it.
fn shakeFirst(hub: *Hub, io: Io, link: *Link, options: *const options_of.Connect) (ShakeError || Allocator.Error)!void {
    const reached = try hub.shake(io, link, &options.handshake, if (options.early) .early else .done);
    if (reached == .early) try hub.shakeAside(io, link, &options.handshake);
}

/// Has the rest of a client's handshake run on a task of its own. Without one it runs on the caller's.
fn shakeAside(hub: *Hub, io: Io, link: *Link, handshake: *const Handshake) (ShakeError || Allocator.Error)!void {
    link.shareEarly();
    link.rest = io.concurrent(shakeRest, .{ hub, io, link, handshake.* }) catch |err| switch (err) {
        error.ConcurrencyUnavailable => {
            _ = try hub.shake(io, link, handshake, .done);
            return;
        },
    };
}

/// How it ended the connection says: whoever has that waits for it.
fn shakeRest(hub: *Hub, io: Io, link: *Link, handshake: Handshake) void {
    const is_connected = if (hub.shake(io, link, &handshake, .done)) |_| true else |_| false;
    if (is_connected) return;
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    aegis.assert.invariant(guard.value().ending != null, "a handshake that came to nothing has ended its connection");
}

/// The socket a new connection goes by, with a share that is the caller's. Where the system gave up all there are, another.
fn doorToBeginBy(hub: *Hub, io: Io) (Allocator.Error || Io.Cancelable || Closed)!*Door {
    {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        const table = guard.value();
        try checkOpen(table);
        // One that was opened for another connection a moment ago does as well as one more.
        if (table.mainDoor() orelse table.freshDoor(clock.now(io), null)) |door| {
            door.retain();
            return door;
        }
    }
    return hub.openFree(io, hub.interface) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled, error.EndpointClosed => |known| return known,
        else => return error.SocketFailed,
    };
}

/// Whether an answer can come from `address` to the socket at `own`, as from where it was sent to.
fn canAnswer(own: *const IpAddress, address: *const IpAddress) bool {
    return address.getPort() != 0 and std.meta.activeTag(own.*) == std.meta.activeTag(address.*) and !isUnspecified(address);
}

/// Gives a connection of this end's its places and its two first ids: its own, and where its first packet goes.
fn enter(hub: *Hub, io: Io, link: *Link) (Allocator.Error || Closed)!struct { wire.ConnectionId, wire.ConnectionId } {
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const table = guard.value();
    try checkOpen(table);
    try hub.schedule.join(io, hub.gpa, &link.node);
    errdefer hub.schedule.leave(io, &link.node);
    const local = try table.dispatch.assign(hub.gpa, &link.entry);
    table.links.append(link);
    return .{ local, table.dispatch.drawFirst() };
}

/// Waits for a client. The share in it is the caller's.
pub fn meetNext(hub: *Hub, io: Io) (Io.Cancelable || Closed)!*Link {
    var guard = try hub.table.acquire(io);
    defer guard.deinit(io);
    // This may be the task of a handshake that made room.
    guard.value().asked -|= 1;
    while (true) {
        const table = guard.value();
        try checkOpen(table);
        aegis.assert.invariant(table.dispatch.is_serving, "an endpoint that accepts was made with `is_serving`");
        const now = clock.now(io);
        hub.forgetStale(io, table, now);
        switch (table.nextClient(now)) {
            .client => |link| {
                table.unstand(link);
                table.dispatch.take(&link.entry);
                table.turn +%= 1;
                link.retain();
                return link;
            },
            .none => {},
            .further => {
                guard.deinit(io);
                guard = hub.table.acquireUncancelable(io);
                continue;
            },
        }
        table.dispatch.idle += 1;
        const woken = guard.wait(&hub.arrived, io, .none);
        guard.value().dispatch.idle -= 1;
        woken catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout, error.WaiterLimit => aegis.assert.never("the wait has no end, and no program has 65,535 tasks here"),
        };
    }
}

/// Runs the handshake with a client, on the calling task, until it is done or early data is taken. After an error the share
/// in it is given back.
pub fn accept(hub: *Hub, io: Io, link: *Link, options: *const options_of.Accept) BeginError!void {
    errdefer link.release();
    if (options.handshake.failure) |failure| failure.* = .{};
    const arrival = &link.arrival.?;
    const tuning = &options.tuning;
    var settings = tuning.settings(io, &link.begun_by.abilitiesFor(&link.address)) catch |err| {
        hub.remove(io, link);
        return err;
    };
    settings.versions = hub.versions;
    const local, const reset_token, const preferred = hub.assign(io, link, tuning.packet_ceiling) catch |err| {
        hub.remove(io, link);
        return err;
    };
    try hub.begin(io, link, .{ .server = .{
        .tls = options.tls,
        .tickets_v2 = options.tickets_v2,
        .early = options.early,
        .settings = settings,
        .address = link.address,
        .version = arrival.version,
        .original_destination = arrival.original,
        .retry_source = arrival.retrySource(),
        .local_id = local,
        .reset_token = reset_token,
        .is_address_validated = arrival.is_proven,
        .preferred = preferred,
    } });
    _ = try hub.shake(io, link, &options.handshake, .early);
}

const Assigned = struct { wire.ConnectionId, wire.ResetToken, ?Offer };

/// Gives a client's connection its first id, and another where it is asked to go elsewhere.
fn assign(hub: *Hub, io: Io, link: *Link, packet_ceiling: u16) (Allocator.Error || Closed)!Assigned {
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const table = guard.value();
    try checkOpen(table);
    const local = try table.dispatch.assign(hub.gpa, &link.entry);
    const preferred = try table.offer(hub.gpa, io, link, packet_ceiling);
    table.stand(link, .shaking, clock.now(io));
    return .{ local, table.dispatch.resetToken(&local), preferred };
}

/// Makes the connection itself. After an error the link has lost its places.
fn begin(hub: *Hub, io: Io, link: *Link, options: @import("../connection/Options.zig").Options) (Machine.InitError || Allocator.Error)!void {
    errdefer hub.remove(io, link);
    const machine = try hub.gpa.create(Machine);
    errdefer hub.gpa.destroy(machine);
    try machine.init(hub.gpa, clock.now(io), options);
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().machine = machine;
}

/// How far `shake` goes: until the program can have the connection for early data, or to the end.
const Reached = enum { early, done };

/// Runs a handshake on the calling task, to its end or until early data goes: signatures and certificates cost their time
/// here, and the endpoint's two tasks go on. After an error the connection is closed, and goes when its peer was told.
///
/// What is left once a server takes early data is a proof the receiving task checks as it opens a packet, so no task waits
/// for that. A client has the server's whole answer to come: it goes on with another call.
///
/// The task is told that it is canceled while it waits for datagrams, or by a later call.
fn shake(hub: *Hub, io: Io, link: *Link, handshake: *const Handshake, until: Reached) (ShakeError || Allocator.Error)!Reached {
    const before = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(before);
    const ends_at = clock.now(io).saturatingAdd(handshake.timeout);
    var load: Inbox.Load = .{};
    defer load.deinit(hub.gpa);
    var progress: Machine.Progress = .begun;
    while (true) {
        link.inbox.take(io, &load);
        const step, const reached = advance(io, link, handshake, &load);
        hub.tell(io, link);
        const is_over = (step == .connected or step == .taken or step == .failed) and link.run(io);
        if (is_over and step == .taken) hub.leaveRest(io, link, ends_at);
        hub.schedule.ready(io, &link.node);
        if (is_over) {
            if (step != .failed) {
                try hub.checkNotMissed(io, link);
                return if (step == .taken) .early else .done;
            }
            hub.endHandshake(io, link);
            if (handshake.failure) |failure| try hub.explain(io, link, failure);
            return error.HandshakeFailed;
        }
        if (step == .offered and until == .early) return .early;
        // Datagrams came with the last step: they are the task's still.
        if (step != .going and step != .offered) continue;
        const is_further = reached != progress;
        progress = reached;
        if (link.arrival != null and hub.hasToYield(io, link, is_further)) {
            hub.abandon(io, link, &load, "others wait");
            return error.HandshakeDisplaced;
        }
        awaitLoad(io, link, ends_at, before) catch |err| {
            hub.abandon(io, link, &load, "the handshake was given up");
            return if (err == error.Timeout) error.HandshakeTimedOut else error.Canceled;
        };
        hub.checkStillOpen(io) catch |err| {
            hub.abandon(io, link, &load, "the endpoint was closed");
            return err;
        };
    }
}

/// Waits for a handshake's next datagrams, with the protection its caller has.
fn awaitLoad(io: Io, link: *Link, ends_at: Instant, protection: Io.CancelProtection) (Io.Cancelable || error{Timeout})!void {
    const before = io.swapCancelProtection(protection);
    defer _ = io.swapCancelProtection(before);
    return link.inbox.wait(io, clock.until(ends_at));
}

/// No task runs a server's handshake any more, and all it waits for is the client's proof: it is asked to make no room, and
/// ends at `ends_at` without that. Its address is still one that nobody has proven, and counts so.
fn leaveRest(hub: *Hub, io: Io, link: *Link, ends_at: Instant) void {
    {
        var guard = link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        guard.value().confirm_by = ends_at;
    }
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const table = guard.value();
    if (link.is_yielding) table.asked -|= 1;
    link.is_yielding = false;
    if (link.place.is_in) table.unstand(link);
}

/// Whether a handshake was asked to make room, which it does unless it just got further. Its client's silence is counted
/// from there: from the server's answer, whatever that waited for, and once more from the first packet that shows that the
/// client read it. No other packet counts, as whoever writes another's address on it can send some without an answer.
fn hasToYield(hub: *Hub, io: Io, link: *Link, is_further: bool) bool {
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const table = guard.value();
    const was_asked = link.is_yielding;
    link.is_yielding = false;
    // The endpoint may have let go of it.
    if (is_further and link.place.is_in) {
        if (was_asked) table.asked -|= 1;
        table.unstand(link);
        table.stand(link, .shaking, clock.now(io));
        return false;
    }
    if (was_asked) table.displaced += 1;
    return was_asked;
}

/// An endpoint that closes leaves a handshake to the task that runs it. Where that was just done, it closes the connection.
fn checkNotMissed(hub: *Hub, io: Io, link: *Link) Closed!void {
    hub.checkStillOpen(io) catch |err| {
        hub.part(io, link, .{ .code = 0, .reason = "the endpoint was closed" });
        return err;
    };
}

const Step = enum {
    going,
    /// A client's: early data goes, and the server has not answered yet.
    offered,
    /// A server's: it takes early data, and has said all it has to say.
    taken,
    connected,
    failed,
};

/// Takes the datagrams of `load`, and answers what the handshake asks. Returns how far a server's has come, too.
fn advance(io: Io, link: *Link, handshake: *const Handshake, load: *const Inbox.Load) struct { Step, Machine.Progress } {
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const machine = guard.value().machine orelse aegis.assert.never("the connection was made before its handshake");
    var rest = load.bytes.items;
    answerAll(io, link, &guard, handshake);
    for (load.items.constItems()) |item| {
        machine.receive(clock.now(io), 0, &link.address, item.mark, rest[0..item.len]);
        rest = rest[item.len..];
        answerAll(io, link, &guard, handshake);
    }
    const core = guard.value();
    core.hear(io);
    return .{ stepOf(link, core), machine.progress() };
}

fn stepOf(link: *const Link, core: *const Link.Core) Step {
    if (core.ending != null) return .failed;
    if (core.is_connected) return .connected;
    if (!core.has_early) return .going;
    return if (link.arrival == null) .offered else .taken;
}

/// Says why a handshake failed. The configurations for another try are the caller's copy; without memory for it, that is
/// the error.
fn explain(hub: *Hub, io: Io, link: *Link, failure: *options_of.Failure) Allocator.Error!void {
    var guard = link.core.acquireUncancelable(io);
    defer guard.deinit(io);
    const core = guard.value();
    const machine = core.machine orelse aegis.assert.never("the connection was made before its handshake");
    const words = machine.closeReason();
    const configs = if (machine.echRetryConfigs()) |lent| try hub.gpa.dupe(u8, lent) else null;
    failure.* = .{
        .ending = core.ending orelse aegis.assert.never("the handshake failed"),
        .words = undefined,
        .words_len = words.len,
        .alert = machine.alertSent(),
        .is_certificate_requested = machine.certificateRequested(),
        .ech_retry = configs,
    };
    @memcpy(failure.words[0..words.len], words);
}

/// The lock is let go for as long as an answer takes: the program may have the connection already. What is asked stays as it
/// is meanwhile, as no other task goes on with the handshake.
fn answerAll(io: Io, link: *Link, guard: *Link.Guarded.Guard, handshake: *const Handshake) void {
    const machine = guard.value().machine orelse aegis.assert.never("the connection was made before its handshake");
    while (machine.request()) |asked| {
        guard.deinit(io);
        const answer = if (handshake.answerer) |answerer| answerer.answer(answerer.context, io, asked) else null;
        guard.* = link.core.acquireUncancelable(io);
        machine.provide(clock.now(io), asked, answer orelse {
            return machine.close(clock.now(io), 0, "a question of the handshake has no answer");
        });
    }
}

fn checkStillOpen(hub: *Hub, io: Io) Closed!void {
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    return checkOpen(guard.value());
}

fn abandon(hub: *Hub, io: Io, link: *Link, load: *Inbox.Load, reason: []const u8) void {
    {
        var guard = link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        const core = guard.value();
        if (core.machine) |machine| machine.close(clock.now(io), 0, reason);
        core.hear(io);
    }
    while (!link.run(io)) link.inbox.take(io, load);
    hub.endHandshake(io, link);
    hub.schedule.ready(io, &link.node);
}

/// A handshake came to nothing. The connection stays for three probe timeouts, some three seconds, to say so to what still
/// comes, but no task is at it: it takes nothing of its address's share, and is not asked to make room.
fn endHandshake(hub: *Hub, io: Io, link: *Link) void {
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const table = guard.value();
    if (!link.place.is_in) return;
    table.unstand(link);
    table.dispatch.settle(&link.entry);
}

// A client that is not taken.

/// Forgets a client. The caller's share in it is given back.
pub fn ignore(hub: *Hub, io: Io, link: *Link) void {
    hub.remove(io, link);
    link.release();
}

/// Tells a client no, and forgets it.
pub fn refuse(hub: *Hub, io: Io, link: *Link, reason: []const u8) Io.Cancelable!void {
    var room: Dispatch.Room = undefined;
    const answer = blk: {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        break :blk guard.value().dispatch.refuse(&link.arrival.?, .connection_refused, reason, &room);
    };
    return hub.answerAndForget(io, link, answer);
}

/// Asks a client to come again and prove its address, and forgets it. False, and nothing is done, where it has done so.
pub fn retry(hub: *Hub, io: Io, link: *Link) Io.Cancelable!bool {
    var room: Dispatch.Room = undefined;
    const answer = blk: {
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        break :blk guard.value().dispatch.retry(clock.now(io), &link.arrival.?, &room) orelse return false;
    };
    try hub.answerAndForget(io, link, answer);
    return true;
}

fn answerAndForget(hub: *Hub, io: Io, link: *Link, answer: []const u8) Io.Cancelable!void {
    const address = link.address;
    const door = link.begun_by;
    door.retain();
    defer door.release();
    hub.ignore(io, link);
    door.socket.send(io, &address, answer) catch |err| {
        if (err == error.Canceled) return error.Canceled;
        // It is a datagram, and any may be lost.
        var guard = hub.table.acquireUncancelable(io);
        defer guard.deinit(io);
        guard.value().refused += 1;
    };
}

// The end.

/// Lets no connection begin any more, and closes all there are.
pub fn close(hub: *Hub, io: Io, code: u62, reason: []const u8) void {
    hub.end(io, code, reason, false);
}

fn end(hub: *Hub, io: Io, code: u62, reason: []const u8, is_broken: bool) void {
    hub.foreign.close(io);
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    hub.shut(io, guard.value());
    if (is_broken) guard.value().is_broken = true;
    var next = guard.value().links.first;
    while (next) |link| : (next = Links.following(link)) {
        hub.part(io, link, .{ .code = code, .reason = reason });
    }
}

/// Clients nobody took go at once.
fn shut(hub: *Hub, io: Io, table: *Table) void {
    table.is_closed = true;
    table.dispatch.stopServing();
    for ([_]Link.Row{ .proven, .unproven }) |row| {
        while (table.rows.getPtrConst(row).first) |link| hub.drop(io, table, link);
    }
    hub.arrived.broadcast(io);
}

const Parting = struct { code: u62, reason: []const u8, timeout: ?Span = null };

/// Ends one connection: at once, or for a timeout once the peer has everything. One whose handshake goes on is left to the
/// task that runs it.
fn part(hub: *Hub, io: Io, link: *Link, parting: Parting) void {
    if (!link.isRunning()) return link.inbox.poke(io);
    {
        var guard = link.core.acquireUncancelable(io);
        defer guard.deinit(io);
        const core = guard.value();
        const machine = core.machine orelse return;
        const now = clock.now(io);
        if (parting.timeout) |timeout| machine.finish(now, parting.code, parting.reason, timeout) else machine.close(now, parting.code, parting.reason);
        core.hear(io);
        // Whoever would open or write is told that it is too late.
        core.wakeAll(io, null);
    }
    hub.schedule.ready(io, &link.node);
}

/// Lets no connection begin any more, ends each once its peer has everything that was finished, and waits until all are
/// gone, `timeout` at most. Returns whether they are.
pub fn finish(hub: *Hub, io: Io, code: u62, reason: []const u8, timeout: Span) Io.Cancelable!bool {
    const ends_at = clock.now(io).saturatingAdd(timeout);
    hub.beginToFinish(io, code, reason, timeout);
    return hub.isGoneBy(io, ends_at);
}

pub fn beginToFinish(hub: *Hub, io: Io, code: u62, reason: []const u8, timeout: Span) void {
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    hub.shut(io, guard.value());
    var next = guard.value().links.first;
    while (next) |link| : (next = Links.following(link)) {
        hub.part(io, link, .{ .code = code, .reason = reason, .timeout = timeout });
    }
}

/// Waits until all connections are gone, up to `ends_at`.
pub fn isGoneBy(hub: *Hub, io: Io, ends_at: Instant) Io.Cancelable!bool {
    var guard = try hub.table.acquire(io);
    defer guard.deinit(io);
    while (guard.value().links.first != null) {
        guard.wait(&hub.idle, io, clock.until(ends_at)) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout => return false,
            error.WaiterLimit => aegis.assert.never("no program has 65,535 tasks here"),
        };
    }
    return true;
}

/// How many connections there are, what strangers sent, and what was lost here.
pub const Census = struct {
    connections: u32,
    /// Those of them that wait for the program, and those with an address nobody has proven.
    waiting: u32,
    unproven: u32,
    /// Datagrams that came and were cut by the system, or had no memory.
    lost: u64,
    /// Datagrams the system did not send. Where this grows the machine is short of something, or a network is gone.
    refused: u64,
    /// Handshakes that ended with `HandshakeDisplaced`. Where this grows there are fewer tasks than clients want.
    displaced: u64,
    /// Datagrams of other protocols that `receiveForeign` had no room for.
    foreign_dropped: u64,
    /// Datagrams that came to it and were handed to another endpoint of its group: none where the system brings each to
    /// its own.
    handed: u64,
    strangers: Dispatch.Counts,

    /// Adds what another endpoint has.
    pub fn add(total: *Census, other: *const Census) void {
        inline for (@typeInfo(Census).@"struct".field_names) |name| {
            if (comptime std.mem.eql(u8, name, "strangers")) continue;
            @field(total, name) += @field(other, name);
        }
        inline for (@typeInfo(Dispatch.Counts).@"struct".field_names) |name| {
            @field(total.strangers, name) += @field(other.strangers, name);
        }
    }
};

pub fn census(hub: *Hub, io: Io) Census {
    const foreign_dropped = hub.foreign.dropped(io);
    var guard = hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const table = guard.value();
    const dispatch = &table.dispatch;
    return .{
        .connections = dispatch.connections,
        .waiting = dispatch.waiting,
        .unproven = dispatch.unproven,
        .lost = table.lost,
        .refused = table.refused,
        .displaced = table.displaced,
        .foreign_dropped = foreign_dropped,
        .handed = table.handed,
        .strangers = dispatch.counts,
    };
}
