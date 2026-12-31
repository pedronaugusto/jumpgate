//! Datagrams on their way out, of any number of connections, given to the `Io` in one call: std's threaded one makes one
//! system call of it on Linux, and one for each datagram elsewhere. Its memory is made once.
//!
//! They lie one behind the other. Where the system cuts one send into many datagrams (`Abilities.segments`), those in a row
//! that go by one socket to one address, with one mark and of one length, are one send: it goes through the kernel once.
const std = @import("std");
const builtin = @import("builtin");
const aegis = @import("aegis");
const list = @import("../connection/list.zig");
const Connection = @import("../connection/Connection.zig");
const wire = @import("../wire.zig");
const Door = @import("Door.zig");
const control = @import("control.zig");
const time = @import("../connection/time.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

/// How long, and how often for one `flush`, the system is given time where it has no room for a datagram.
pub const pause: time.Span = .literal("1ms");
const max_pauses = 4;
/// The most bytes of one send. The system counts its headers too.
const max_send = 65_000;
/// How many sends of several datagrams the system refuses in a row before each datagram is one for good.
const max_refusals = 3;

/// Room for one datagram.
pub const Slot = [Connection.max_datagram_size]u8;

/// How many sockets one endpoint's batch has datagrams for at most. A client's connections go by one, and those that change
/// their network by another; a server's by the one they came to and by that of the address it prefers. Past so many the
/// batch counts as full. No connection has more, so an empty batch takes any.
const doors_of_one = 4;
/// How many an endpoint of a group adds to a batch for all of them, which has one of the group's port at least for each: with
/// fewer than all have a tick would be sent in pieces.
const doors_of_each = 2;

/// The datagrams of one send: by which socket, where in `bytes` they begin and how long they are together, how many, each how
/// long but the last, which may be shorter, and with which mark.
const Run = struct { door: *Door, from: usize, len: usize, many: usize, each: usize, mark: wire.Mark };

/// Where the system says that nothing can go at all, and by which socket: only where nothing went, as a datagram that did,
/// before or after, says that something can. With more than so many places the others are not kept, and are heard of with
/// the next datagram.
pub const Barred = struct {
    places: aegis.bounded.Array(Place, max_barred) = .init,

    /// The socket only to be compared.
    const Place = struct { door: *const Door, address: IpAddress };
    const max_barred = 64;

    fn indexOf(barred: *const Barred, door: *const Door, address: *const IpAddress) ?usize {
        for (barred.places.constItems(), 0..) |*place, index| if (place.door == door and place.address.eql(address)) return index;
        return null;
    }

    pub fn has(barred: *const Barred, door: *const Door, address: *const IpAddress) bool {
        return barred.indexOf(door, address) != null;
    }

    fn add(barred: *Barred, door: *const Door, address: *const IpAddress) void {
        if (barred.places.isFull() or barred.has(door, address)) return;
        barred.places.append(.{ .door = door, .address = address.* }) catch aegis.assert.never("there is room for one more");
    }

    fn takeBack(barred: *Barred, door: *const Door, address: *const IpAddress) void {
        const index = barred.indexOf(door, address) orelse return;
        _ = barred.places.swapRemove(index) catch aegis.assert.never("the place was found");
    }

    pub fn isEmpty(barred: *const Barred) bool {
        return barred.places.len() == 0;
    }

    pub fn clear(barred: *Barred) void {
        barred.places = .init;
    }
};

/// Whether the system says of a datagram that it cannot go where it is to, whatever it is and whenever. A full buffer is
/// none, nor an interface that is down, and neither is `ConnectionRefused`: that is somebody's ICMP about an earlier one.
fn isBarring(err: Io.net.Socket.SendTimeoutError) bool {
    return switch (err) {
        error.NetworkUnreachable, error.HostUnreachable, error.AccessDenied, error.AddressFamilyUnsupported => true,
        else => false,
    };
}

/// The datagrams, one behind the other, and how many bytes they are.
bytes: []u8,
used: usize = 0,
/// How many there are, and how many there is room for.
many: usize = 0,
capacity: usize,
/// The sends, `len` of them.
runs: []Run,
addresses: []IpAddress,
messages: []Io.net.OutgoingMessage,
controls: []control.Outgoing,
len: usize = 0,
/// How many of them have gone, or were passed over.
gone: usize = 0,
/// How many datagrams one send may be, and how many of several the system refused since it last took one.
segments: u16,
refusals: u8 = 0,
/// The sockets its datagrams go by, with a share in each until it is cleared. Its memory is made once.
doors: std.ArrayList(Held),

const Batch = @This();

/// `is_full`: whether the system had no room there for this `flushNow`.
const Held = struct { door: *Door, is_full: bool = false };

/// Room for `capacity` datagrams of one endpoint, one at least, of which `segments` at most go in one send.
pub fn init(gpa: Allocator, capacity: usize, segments: u16) Allocator.Error!Batch {
    return initForAll(gpa, capacity, segments, 1);
}

/// `init` for the datagrams of so many endpoints of a group.
pub fn initForAll(gpa: Allocator, capacity: usize, segments: u16, endpoints: usize) Allocator.Error!Batch {
    const most = @max(capacity, 1);
    var doors: std.ArrayList(Held) = try .initCapacity(gpa, @max(doors_of_one, doors_of_each * endpoints));
    errdefer doors.deinit(gpa);
    const bytes = try gpa.alloc(u8, most * @sizeOf(Slot));
    errdefer gpa.free(bytes);
    const runs = try gpa.alloc(Run, most);
    errdefer gpa.free(runs);
    const addresses = try gpa.alloc(IpAddress, most);
    errdefer gpa.free(addresses);
    const messages = try gpa.alloc(Io.net.OutgoingMessage, most);
    errdefer gpa.free(messages);
    const controls = try gpa.alloc(control.Outgoing, most);
    return .{
        .bytes = bytes,
        .capacity = most,
        .runs = runs,
        .addresses = addresses,
        .messages = messages,
        .controls = controls,
        .segments = segments,
        .doors = doors,
    };
}

pub fn deinit(batch: *Batch, gpa: Allocator) void {
    batch.clear();
    batch.doors.deinit(gpa);
    gpa.free(batch.bytes);
    gpa.free(batch.runs);
    gpa.free(batch.addresses);
    gpa.free(batch.messages);
    gpa.free(batch.controls);
    batch.* = undefined;
}

/// Where the next datagram is to be written, null where there is no room before a `flush`.
pub fn slot(batch: *Batch) ?*Slot {
    return if (batch.many == batch.capacity) null else batch.bytes[batch.used..][0..@sizeOf(Slot)];
}

/// Whether a datagram by `door` can be added, as far as sockets go. Then the batch has a share in it.
pub fn admits(batch: *Batch, door: *Door) bool {
    // The last one's, mostly.
    if (batch.len > 0 and batch.runs[batch.len - 1].door == door) return true;
    if (batch.heldOf(door) != null) return true;
    batch.doors.appendBounded(.{ .door = door }) catch |err| switch (err) {
        error.OutOfMemory => return false,
    };
    door.retain();
    return true;
}

fn heldOf(batch: *const Batch, door: *const Door) ?*Held {
    for (batch.doors.items) |*held| if (held.door == door) return held;
    return null;
}

/// `admits` for every socket another batch has.
fn admitsAll(batch: *Batch, other: *const Batch) bool {
    for (other.doors.items) |held| if (!batch.admits(held.door)) return false;
    return true;
}

/// The first `len` bytes of the slot are a datagram to `to`, by `door`, which it `admits`, and go with `mark`.
pub fn commit(batch: *Batch, door: *Door, len: usize, to: *const IpAddress, mark: wire.Mark) void {
    if (batch.doesJoin(door, len, to, mark)) {
        const at = batch.len - 1;
        batch.runs[at].many += 1;
        batch.runs[at].len += len;
        batch.write(at);
    } else {
        batch.runs[batch.len] = .{ .door = door, .from = batch.used, .len = len, .many = 1, .each = len, .mark = mark };
        batch.addresses[batch.len] = to.*;
        batch.write(batch.len);
        batch.len += 1;
    }
    batch.used += len;
    batch.many += 1;
}

/// Whether a datagram goes in one send with the last.
fn doesJoin(batch: *const Batch, door: *const Door, len: usize, to: *const IpAddress, mark: wire.Mark) bool {
    if (batch.len == batch.gone) return false;
    const last = &batch.runs[batch.len - 1];
    if (last.door != door) return false;
    // Its bytes are not the last where a flush kept it and sent what came after.
    if (last.from + last.len != batch.used) return false;
    // Behind a shorter one nothing goes, nor behind an empty one.
    const is_open = last.each > 0 and last.len == last.many * last.each and last.many < @min(batch.segments, door.asked.abilities.segments);
    return is_open and len > 0 and len <= last.each and last.len + len <= max_send and last.mark == mark and batch.addresses[batch.len - 1].eql(to);
}

/// Writes the message of the send at `at`, whose run and address are there.
fn write(batch: *Batch, at: usize) void {
    const run = &batch.runs[at];
    const bytes = batch.bytes[run.from..][0..run.len];
    const each: ?u16 = if (run.many > 1) @intCast(run.each) else null; // safe: at most a slot
    batch.messages[at] = .{
        .address = &batch.addresses[at],
        .data_ptr = bytes.ptr,
        .data_len = bytes.len,
        .control = control.forSend(&batch.controls[at], &batch.addresses[at], run.mark, each),
    };
}

/// Whether nothing is in it.
pub fn isEmpty(batch: *const Batch) bool {
    return batch.len == 0;
}

/// How many datagrams a flush left.
pub fn left(batch: *const Batch) usize {
    var many: usize = 0;
    for (batch.runs[batch.gone..batch.len]) |*run| many += run.many;
    return many;
}

/// Copies what is `left` of another batch behind its own, as many as there is room for, and returns how many.
pub fn take(batch: *Batch, other: *const Batch) usize {
    var many: usize = 0;
    for (other.gone..other.len) |at| {
        const run = &other.runs[at];
        var rest = other.bytes[run.from..][0..run.len];
        for (0..run.many) |_| {
            const room = batch.slot() orelse return many;
            if (!batch.admits(run.door)) return many;
            const len = @min(run.each, rest.len);
            @memcpy(room[0..len], rest[0..len]);
            batch.commit(run.door, len, &other.addresses[at], run.mark);
            rest = rest[len..];
            many += 1;
        }
    }
    return many;
}

/// Makes a send of each datagram that is left: the system did not take several as one. Of some it never does, where the
/// network card cannot do its part or IPsec is on the way, so after a few in a row no more are made. Of others it does not
/// this time: one is longer than the link takes, as a packet that tries a larger size may be.
fn split(batch: *Batch) void {
    batch.refusals += 1;
    if (batch.refusals == max_refusals) batch.segments = 1;
    // From the last on: each goes to a later place than it had, or stays.
    var to = batch.gone + batch.left();
    var from = batch.len;
    batch.len = to;
    while (from > batch.gone) {
        from -= 1;
        const run = batch.runs[from];
        const address = batch.addresses[from];
        var left_of_run = run.many;
        while (left_of_run > 0) {
            left_of_run -= 1;
            to -= 1;
            const begins = left_of_run * run.each;
            const len = @min(run.each, run.len - begins);
            batch.runs[to] = .{ .door = run.door, .from = run.from + begins, .len = len, .many = 1, .each = len, .mark = run.mark };
            batch.addresses[to] = address;
            batch.write(to);
        }
    }
}

/// Whether an earlier send than the next was to the same address by the same socket. It went, or the address is barred.
fn hasTried(batch: *const Batch, door: *const Door, address: *const IpAddress) bool {
    for (batch.runs[0..batch.gone], batch.addresses[0..batch.gone]) |*run, *known| if (run.door == door and known.eql(address)) return true;
    return false;
}

/// The system refused the next send. Returns how many datagrams are passed over for it: none where it was several, which go
/// one by one then, unless it is about where they are to go. That is said to `barred`, if there is one.
fn passOver(batch: *Batch, err: Io.net.Socket.SendTimeoutError, barred: ?*Barred) usize {
    const run = &batch.runs[batch.gone];
    if (isBarring(err)) {
        if (barred) |places| if (!batch.hasTried(run.door, &batch.addresses[batch.gone])) places.add(run.door, &batch.addresses[batch.gone]);
        batch.gone += 1;
        return run.many;
    }
    if (run.many > 1) {
        batch.split();
        return 0;
    }
    batch.gone += 1;
    return 1;
}

/// So many sends have gone.
fn went(batch: *Batch, sent: usize, barred: ?*Barred) void {
    if (barred) |places| if (!places.isEmpty()) {
        for (batch.runs[batch.gone..][0..sent], batch.addresses[batch.gone..][0..sent]) |*run, *address| places.takeBack(run.door, address);
    };
    for (batch.runs[batch.gone..][0..sent]) |*run| {
        if (run.many > 1) batch.refusals = 0;
    }
    batch.gone += sent;
}

/// Empties it. What has not gone is lost.
pub fn clear(batch: *Batch) void {
    for (batch.doors.items) |held| held.door.release();
    batch.doors.clearRetainingCapacity();
    batch.len = 0;
    batch.gone = 0;
    batch.many = 0;
    batch.used = 0;
}

/// Sends what the system takes at once, for a task that waits for no socket. Where a socket has no room what is left for it
/// stays in its order, as `left` has it, until `clear`, and what goes by the others is sent. After `Canceled` all that has
/// not gone stays. Returns how many the system did not take for another reason: they are passed over.
pub fn flushNow(batch: *Batch, io: Io) Io.Cancelable!usize {
    for (batch.doors.items) |*held| held.is_full = false;
    const first = batch.gone;
    // What stays lies before what is still to be looked at.
    var end = first;
    defer {
        end = batch.keep(end, batch.len - batch.gone);
        batch.gone = first;
        batch.len = end;
    }
    var refused: usize = 0;
    while (batch.gone < batch.len) {
        const door, const messages = batch.nextOfOne();
        const held = batch.heldOf(door) orelse aegis.assert.never("the batch has a share in each socket it sends by");
        if (held.is_full) {
            end = batch.keep(end, messages.len);
            continue;
        }
        const failure, const sent = sendNow(io, &door.socket, messages);
        batch.went(sent, null);
        const err = failure orelse {
            held.is_full = sent == 0;
            continue;
        };
        if (err == error.Canceled) return error.Canceled;
        if (err == error.SystemResources) held.is_full = true else refused += batch.passOver(err, null);
    }
    return refused;
}

/// Puts the next `many` sends at `to`, which is no later than where they are, and goes on behind them. Returns the place
/// behind them there.
fn keep(batch: *Batch, to: usize, many: usize) usize {
    for (to.., batch.gone..batch.gone + many) |place, from| {
        if (place == from) continue;
        batch.runs[place] = batch.runs[from];
        batch.addresses[place] = batch.addresses[from];
        batch.write(place);
    }
    batch.gone += many;
    return to + many;
}

/// The sends that are next and go by one socket, and that socket.
fn nextOfOne(batch: *const Batch) struct { *Door, []Io.net.OutgoingMessage } {
    const door = batch.runs[batch.gone].door;
    // All of them, mostly.
    var last = batch.len;
    if (batch.doors.items.len > 1) {
        last = batch.gone + 1;
        while (last < batch.len and batch.runs[last].door == door) last += 1;
    }
    return .{ door, batch.messages[batch.gone..last] };
}

const Sent = struct { ?Io.net.Socket.SendTimeoutError, usize };

/// Sends without a wait: `SystemResources` where the socket is full.
fn sendNow(io: Io, socket: *const Io.net.Socket, messages: []Io.net.OutgoingMessage) Sent {
    // On Windows std begins no datagram in a batch of operations, and its other call does not wait.
    if (builtin.target.os.tag == .windows) return socket.sendManyTimeout(io, messages, .{}, .none);
    var storage: [1]Io.Operation.Storage = undefined;
    var one: Io.Batch = .init(&storage);
    one.addAt(0, .{ .net_send = .{ .socket_handle = socket.handle, .messages = messages, .flags = .{} } });
    one.awaitConcurrent(io, .{ .duration = .{ .raw = .zero, .clock = .awake } }) catch |err| switch (err) {
        error.Canceled => {
            one.cancel(io);
            return .{ error.Canceled, 0 };
        },
        // It may have gone in the last moment.
        error.Timeout => one.cancel(io),
        // An `Io` that can only wait.
        error.ConcurrencyUnavailable => return socket.sendManyTimeout(io, messages, .{}, .none),
    };
    const done = one.next() orelse return .{ error.SystemResources, 0 };
    const failure, const sent = done.result.net_send;
    return .{ failure, sent };
}

/// Sends everything, for a task that may wait: where the system has no room it is given a little time. One it does not take
/// is passed over, as a datagram may always be lost: its connection notices. Returns how many those are. After `Canceled`
/// what has not gone is `left`: a connection that said its last word says it once. `barred` hears where
/// nothing can go at all.
pub fn flush(batch: *Batch, io: Io, barred: ?*Barred) Io.Cancelable!usize {
    var refused: usize = 0;
    var pauses: usize = 0;
    while (batch.gone < batch.len) {
        const door, const messages = batch.nextOfOne();
        const failure, const sent = door.socket.sendManyTimeout(io, messages, .{}, .none);
        batch.went(sent, barred);
        const err = failure orelse if (sent > 0) continue else {
            refused += batch.left();
            break;
        };
        if (err == error.Canceled) return error.Canceled;
        if (err == error.SystemResources and pauses < max_pauses) {
            pauses += 1;
            try io.sleep(pause.toIoDuration(), .awake);
            continue;
        }
        refused += batch.passOver(err, barred);
    }
    batch.clear();
    return refused;
}

/// What the system had no room for while a program's own thread sent: the sending task sends it after. One batch waits for
/// that task and one is in its hands, so neither thread waits for the other's call. Whoever has a share of it keeps it: the
/// thread's outbox, and the endpoint for as long as something is to go.
pub const Rest = struct {
    gpa: Allocator,
    shares: aegis.Atomic(Shares) = .init(.fromRaw(1)),
    /// Behind the lock of the endpoint's list of them: its place there, what waits and since when, and whether the sending
    /// task has some in its hands.
    place: list.Link(Rest) = .{},
    waiting: Batch,
    since: time.Instant = .epoch,
    is_in_hand: bool = false,
    /// The sending task's, and since when that waited.
    in_hand: Batch,
    in_hand_since: time.Instant = .epoch,

    const Shares = aegis.units.Count(opaque {}, u32);

    /// Makes one with one share, and room for so many datagrams of so many endpoints in each batch, as its outbox' has.
    pub fn create(gpa: Allocator, capacity: usize, segments: u16, endpoints: usize) Allocator.Error!*Rest {
        const rest = try gpa.create(Rest);
        errdefer gpa.destroy(rest);
        var waiting: Batch = try .initForAll(gpa, capacity, segments, endpoints);
        errdefer waiting.deinit(gpa);
        rest.* = .{ .gpa = gpa, .waiting = waiting, .in_hand = try .initForAll(gpa, capacity, segments, endpoints) };
        return rest;
    }

    pub fn retain(rest: *Rest) void {
        _ = rest.shares.fetchAddWrapping(.fromRaw(1), .monotonic);
    }

    /// Gives a share back. The last one takes its memory with it.
    pub fn release(rest: *Rest) void {
        if (rest.shares.fetchSubWrapping(.fromRaw(1), .acq_rel).compare(.fromRaw(1)) == .gt) return;
        rest.waiting.deinit(rest.gpa);
        rest.in_hand.deinit(rest.gpa);
        rest.gpa.destroy(rest);
    }

    /// Whether something of it has not gone yet, so that what comes later is to go behind it.
    pub fn isBehind(rest: *const Rest) bool {
        return rest.is_in_hand or !rest.waiting.isEmpty();
    }

    /// Takes what `batch` has left, and leaves it empty. Where it does not fit behind what waits, that goes: it is older, and
    /// a game's later state is worth more. Returns how many were dropped so. Batches of one size change places, and a
    /// smaller one's datagrams are copied.
    pub fn hold(rest: *Rest, now: time.Instant, batch: *Batch) usize {
        defer batch.clear();
        const waiting = &rest.waiting;
        const does_fit = waiting.capacity - waiting.many >= batch.left() and waiting.admitsAll(batch);
        const dropped = if (does_fit) 0 else waiting.left();
        if (!does_fit) waiting.clear();
        if (waiting.isEmpty()) rest.since = now;
        if (waiting.isEmpty() and waiting.capacity == batch.capacity) {
            std.mem.swap(Batch, waiting, batch);
        } else {
            const taken = waiting.take(batch);
            aegis.assert.invariant(taken == batch.left(), "a rest has the room of its outbox at least");
        }
        return dropped;
    }

    /// Puts what waits into the sending task's hands, which are empty.
    pub fn hand(rest: *Rest) void {
        std.mem.swap(Batch, &rest.waiting, &rest.in_hand);
        rest.in_hand_since = rest.since;
        rest.is_in_hand = true;
    }
};
