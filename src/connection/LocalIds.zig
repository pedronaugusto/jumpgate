//! The connection ids this end gives the peer to send to (RFC 9000 §5.1), with their reset tokens: the handshake's, and
//! further ones, so that a peer that goes to another address has one there that nobody saw before (§9.5). The caller makes
//! them, as it is the caller that finds the connection by them.
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const ConnectionId = wire.ConnectionId;
const Instant = time.Instant;
const ResetToken = wire.ResetToken;

/// How many the peer has at a time, where it keeps so many: one for each address it may be at, and one to spare.
pub const max_ids = 4;
/// How many there are in all, with those the peer gave up, which packets on their way still go to. A peer that gives them
/// up faster than they leave has no new one until one has left.
pub const max_held = 2 * max_ids;

/// The number of one of this end's ids. It says nothing of the peer's.
pub const Number = enum(u62) {
    /// The handshake's.
    first = 0,
    _,
};

const Entry = struct {
    sequence: Number,
    id: ConnectionId,
    token: ?ResetToken,
    /// Whether the peer is to be told of it, now or once more, whether it was at all, and whether it has said that it was.
    is_due: bool,
    was_sent: bool,
    is_known: bool = false,
    /// Until when it is kept after the peer gave it up. Null: it did not.
    leaves_at: ?Instant = null,
};

/// Lowest number first.
entries: aegis.bounded.Array(Entry, max_held) = .init,
/// The number of the next one.
next: Number = @fromBackingInt(1),
/// How many the peer may have now.
most: usize = 1,

const LocalIds = @This();

pub const Error = error{UnknownConnectionId};

/// Begins with the id of the handshake.
pub fn init(id: ConnectionId) LocalIds {
    var ids: LocalIds = .{};
    ids.entries.append(.{ .sequence = .first, .id = id, .token = null, .is_due = false, .was_sent = true, .is_known = true }) catch
        aegis.assert.never("the table is empty");
    return ids;
}

/// The peer hears of another in the handshake itself, with a server's other address: it is number 1 (§5.1.1).
pub fn addInHandshake(ids: *LocalIds, id: *const ConnectionId, token: *const ResetToken) void {
    const second: Number = @fromBackingInt(1);
    aegis.assert.invariant(ids.next == second, "the handshake's ids are the first");
    ids.entries.append(.{ .sequence = second, .id = id.*, .token = token.*, .is_due = false, .was_sent = true, .is_known = true }) catch
        aegis.assert.never("one other is in the table");
    ids.next = @fromBackingInt(2);
}

/// The peer keeps `limit` of them: its `active_connection_id_limit`. An end that is sent to without an id has none to give
/// (§19.15).
pub fn allow(ids: *LocalIds, limit: u64) void {
    if (ids.entries.constItems()[0].id.len() == 0) return;
    ids.most = @intCast(@min(limit, max_ids)); // safe: at most `max_ids`
}

/// The number of an id the peer may send to.
pub fn numberOf(ids: *const LocalIds, id: *const ConnectionId) ?Number {
    for (ids.entries.constItems()) |*entry| if (entry.id.eql(id)) return entry.sequence;
    return null;
}

/// Whether the peer is to have one more.
pub fn isWanted(ids: *const LocalIds) bool {
    var many: usize = 0;
    for (ids.entries.constItems()) |*entry| many += @intFromBool(entry.leaves_at == null);
    return many < ids.most and !ids.entries.isFull();
}

/// Gives the peer one more, where one is wanted. It is as long as the first: a short header does not say how long its id is.
pub fn add(ids: *LocalIds, id: *const ConnectionId, token: *const ResetToken) void {
    aegis.assert.invariant(ids.isWanted(), "an id is given where one is wanted");
    aegis.assert.invariant(id.len() == ids.entries.constItems()[0].id.len(), "a connection's ids are of one length");
    aegis.assert.invariant(ids.numberOf(id) == null, "an id is given once");
    ids.entries.append(.{ .sequence = ids.next, .id = id.*, .token = token.*, .is_due = true, .was_sent = false }) catch
        aegis.assert.never("one more was wanted, so there is room");
    ids.next = @fromBackingInt(@backingInt(ids.next) + 1);
}

fn find(ids: *LocalIds, sequence: Number) ?*Entry {
    for (ids.entries.items()) |*entry| if (entry.sequence == sequence) return entry;
    return null;
}

/// The next id to tell the peer of. `sent` takes it off.
pub fn due(ids: *const LocalIds) ?wire.frame.NewConnectionId {
    for (ids.entries.constItems()) |*entry| if (entry.is_due and entry.leaves_at == null) return frameOf(entry);
    return null;
}

/// The first id numbered above `last` that the peer has not said it has, whether it was told of it or not. For a packet that
/// tries another way: a peer that has no id to answer it by is silent, and what told it of them may be lost with the way in
/// use (RFC 9000 §9.5). `told` says that it went.
pub fn unknown(ids: *const LocalIds, last: Number) ?wire.frame.NewConnectionId {
    for (ids.entries.constItems()) |*entry| {
        if (entry.is_known or entry.leaves_at != null or @backingInt(entry.sequence) <= @backingInt(last)) continue;
        return frameOf(entry);
    }
    return null;
}

/// The frame `unknown` gave was written. Nobody hears what becomes of that packet, so an id that was to be told still is.
pub fn told(ids: *LocalIds, sequence: Number) void {
    const entry = ids.find(sequence) orelse return;
    entry.was_sent = true;
}

fn frameOf(entry: *const Entry) wire.frame.NewConnectionId {
    const token = entry.token orelse aegis.assert.never("the handshake's id is the only one without");
    return .{ .sequence = @backingInt(entry.sequence), .retire_prior_to = 0, .connection_id = entry.id, .reset_token = token };
}

/// The frame `due` gave was written.
pub fn sent(ids: *LocalIds, sequence: Number) void {
    const entry = ids.find(sequence) orelse return;
    entry.is_due = false;
    entry.was_sent = true;
}

pub fn acknowledged(ids: *LocalIds, sequence: Number) void {
    const entry = ids.find(sequence) orelse return;
    entry.is_due = false;
    entry.is_known = true;
}

/// The packet with it was lost, or is asked about: the peer is told again.
pub fn lost(ids: *LocalIds, sequence: Number) void {
    const entry = ids.find(sequence) orelse return;
    if (!entry.is_known) entry.is_due = true;
}

/// Takes a RETIRE_CONNECTION_ID frame, of a packet that came to the id numbered `came_to`. The id is found for `keep` more,
/// as packets sent before may come after. The frame may come several times. One that names an id the peer cannot know, or
/// the one its own packet came to, is a fault (§19.16).
pub fn giveUp(ids: *LocalIds, now: Instant, sequence: Number, came_to: Number, keep: time.Span) Error!void {
    if (@backingInt(sequence) >= @backingInt(ids.next) or sequence == came_to) return error.UnknownConnectionId;
    const entry = ids.find(sequence) orelse return;
    if (!entry.was_sent) return error.UnknownConnectionId;
    if (entry.leaves_at == null) entry.leaves_at = now.saturatingAdd(keep);
}

fn firstGone(ids: *const LocalIds, now: Instant) ?usize {
    for (ids.entries.constItems(), 0..) |*entry, i| if (time.isPast(entry.leaves_at, now)) return i;
    return null;
}

/// Whether `takeGone` has one to give.
pub fn hasGone(ids: *const LocalIds, now: Instant) bool {
    return ids.firstGone(now) != null;
}

/// An id that was given up long enough ago. It is nobody's from here on.
pub fn takeGone(ids: *LocalIds, now: Instant) ?ConnectionId {
    const entry = ids.entries.remove(ids.firstGone(now) orelse return null) catch aegis.assert.never("its place was found just now");
    return entry.id;
}
