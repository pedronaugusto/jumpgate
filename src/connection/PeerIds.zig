//! The connection ids the peer gave to be sent to by (RFC 9000 §5.1), with their reset tokens. Each is used on one path
//! (§9.5): `take` gives one that no path had yet, by its number, and whoever took it says when the path is gone.
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const ConnectionId = wire.ConnectionId;
const ResetToken = wire.ResetToken;

/// How many are kept: this end's `active_connection_id_limit`.
pub const max_ids = 4;
/// How many may be given up and not acknowledged yet, and how many of those given up last are known by their numbers.
const max_retiring = 16;

/// The number of one of the peer's ids. It says nothing of this end's own.
pub const Number = enum(u62) {
    /// The handshake's.
    first = 0,
    _,

    fn isBelow(number: Number, limit: Number) bool {
        return @backingInt(number) < @backingInt(limit);
    }
};

const Entry = struct {
    sequence: Number,
    id: ConnectionId,
    token: ?ResetToken,
    /// Whether a path has it.
    is_used: bool = false,
};

pub const Error = error{ TooManyConnectionIds, ConnectionIdReused };

/// Lowest number first. There is always one.
entries: aegis.bounded.Array(Entry, max_ids) = .init,
/// All numbered below it are given up.
retired_below: Number = .first,
/// Those given up one by one, the oldest first. The frame that brought one may come once more.
given_up: aegis.bounded.Ring(Number, max_retiring) = .init,
/// To be told to the peer, and how many it was told of and has not acknowledged.
retiring: aegis.bounded.Array(Number, max_retiring) = .init,
unacknowledged: usize = 0,

const PeerIds = @This();

/// Begins with the id of the handshake, number 0, which the first path has.
pub fn init(id: ConnectionId) PeerIds {
    var ids: PeerIds = .{};
    ids.entries.append(.{ .sequence = .first, .id = id, .token = null, .is_used = true }) catch aegis.assert.never("the table is empty");
    return ids;
}

fn find(ids: *const PeerIds, sequence: Number) ?*const Entry {
    for (ids.entries.constItems()) |*entry| if (entry.sequence == sequence) return entry;
    return null;
}

/// Whether the peer still takes this one.
pub fn has(ids: *const PeerIds, sequence: Number) bool {
    return ids.find(sequence) != null;
}

/// The id with a number that a path has.
pub fn get(ids: *const PeerIds, sequence: Number) *const ConnectionId {
    const entry = ids.find(sequence) orelse aegis.assert.never("a path's id is in the table");
    return &entry.id;
}

/// The token of an id a path has.
pub fn tokenOf(ids: *const PeerIds, sequence: Number) ?ResetToken {
    const entry = ids.find(sequence) orelse aegis.assert.never("a path's id is in the table");
    return entry.token;
}

/// Whether the peer is sent to without an id. Then all paths have the same.
pub fn areEmpty(ids: *const PeerIds) bool {
    return ids.entries.constItems()[0].id.len() == 0;
}

/// Whether `take` has one to give.
pub fn hasSpare(ids: *const PeerIds) bool {
    if (ids.areEmpty()) return true;
    for (ids.entries.constItems()) |*entry| if (!entry.is_used) return true;
    return false;
}

/// The number of an id for a path that had none, so that nobody sees by it that it is the same peer (§9.5). Null where the
/// peer gave no more.
pub fn take(ids: *PeerIds) ?Number {
    if (ids.areEmpty()) return .first;
    for (ids.entries.items()) |*entry| {
        if (entry.is_used) continue;
        entry.is_used = true;
        return entry.sequence;
    }
    return null;
}

/// The number of one that some path has, where the peer took back so many that there is no other.
pub fn first(ids: *const PeerIds) Number {
    return ids.entries.constItems()[0].sequence;
}

/// No path has this one any more. The last of all stays: something has to be sent to.
pub fn giveUp(ids: *PeerIds, sequence: Number) Error!void {
    if (ids.areEmpty() or ids.entries.len() == 1) return;
    for (ids.entries.constItems(), 0..) |*entry, i| {
        if (entry.sequence != sequence) continue;
        _ = ids.entries.remove(i) catch aegis.assert.never("its place was found just now");
        if (ids.given_up.isFull()) _ = ids.given_up.pop();
        ids.given_up.push(sequence) catch aegis.assert.never("it is not full");
        return ids.retire(sequence);
    }
}

/// The server said how it is sent to: by the source id of its first packet, or of its Retry.
pub fn setFirst(ids: *PeerIds, id: ConnectionId) void {
    ids.entries.items()[0].id = id;
}

/// The token of the first id, from the server's parameters.
pub fn setFirstToken(ids: *PeerIds, token: ResetToken) void {
    for (ids.entries.items()) |*entry| if (entry.sequence == .first) {
        entry.token = token;
    };
}

fn wasGivenUp(ids: *const PeerIds, sequence: Number) bool {
    var numbers = ids.given_up.constIterator();
    while (numbers.next()) |number| if (number.* == sequence) return true;
    return false;
}

/// Takes a NEW_CONNECTION_ID frame. It may come several times (§19.15).
pub fn add(ids: *PeerIds, new: *const wire.frame.NewConnectionId) Error!void {
    // An end that is sent to without an id has none to change (§19.15).
    if (ids.areEmpty()) return error.ConnectionIdReused;
    const is_known = try ids.isKnown(new);
    const sequence: Number = @fromBackingInt(new.sequence);
    const limit: Number = @fromBackingInt(new.retire_prior_to);
    if (ids.retired_below.isBelow(limit)) try ids.retireBelow(limit, new);
    if (is_known or ids.wasGivenUp(sequence)) return;
    if (sequence.isBelow(ids.retired_below)) return ids.retire(sequence);
    // It took the place of all others just now.
    if (ids.has(sequence)) return;
    ids.insert(.{ .sequence = sequence, .id = new.connection_id, .token = new.reset_token }) catch |err| switch (err) {
        error.Full => return error.TooManyConnectionIds,
    };
}

/// Whether the id came before. One number has one id and one token, and one id one number.
fn isKnown(ids: *const PeerIds, new: *const wire.frame.NewConnectionId) Error!bool {
    for (ids.entries.constItems()) |*entry| {
        const is_same_id = entry.id.eql(&new.connection_id);
        if ((@backingInt(entry.sequence) == new.sequence) != is_same_id) return error.ConnectionIdReused;
        if (!is_same_id) continue;
        const token = entry.token orelse return error.ConnectionIdReused;
        if (!token.matches(&new.reset_token.bytes)) return error.ConnectionIdReused;
        return true;
    }
    return false;
}

fn insert(ids: *PeerIds, entry: Entry) error{Full}!void {
    var at: usize = 0;
    for (ids.entries.constItems()) |there| {
        if (there.sequence.isBelow(entry.sequence)) at += 1;
    }
    ids.entries.insert(at, entry) catch |err| switch (err) {
        error.Full => return error.Full,
        else => aegis.assert.never("a place among the entries or behind them"),
    };
}

/// Gives up all ids numbered below `limit`. Where none is left, `new` takes their place at once, so that there is
/// always one to send to. The paths that had one of them need another.
fn retireBelow(ids: *PeerIds, limit: Number, new: *const wire.frame.NewConnectionId) Error!void {
    ids.retired_below = limit;
    while (ids.entries.len() > 0 and ids.entries.constItems()[0].sequence.isBelow(limit)) {
        const entry = ids.entries.remove(0) catch aegis.assert.never("there is a first entry");
        try ids.retire(entry.sequence);
    }
    if (ids.entries.len() == 0) {
        ids.insert(.{ .sequence = @fromBackingInt(new.sequence), .id = new.connection_id, .token = new.reset_token }) catch
            aegis.assert.never("the table is empty");
    }
}

fn retire(ids: *PeerIds, sequence: Number) Error!void {
    if (ids.retiring.len() + ids.unacknowledged >= max_retiring) return error.TooManyConnectionIds;
    ids.retiring.append(sequence) catch |err| switch (err) {
        error.Full => return error.TooManyConnectionIds,
    };
}

/// The number of an id to be given up, for a RETIRE_CONNECTION_ID frame. `sent` takes it off.
pub fn toRetire(ids: *const PeerIds) ?Number {
    const waiting = ids.retiring.constItems();
    return if (waiting.len == 0) null else waiting[waiting.len - 1];
}

/// The frame `toRetire` gave a number for was written.
pub fn retireSent(ids: *PeerIds) void {
    if (ids.retiring.pop() != null) ids.unacknowledged += 1;
}

pub fn retireAcknowledged(ids: *PeerIds) void {
    ids.unacknowledged -= 1;
}

/// The packet was lost: the number is to be told again.
pub fn retireLost(ids: *PeerIds, sequence: Number) void {
    ids.unacknowledged -= 1;
    ids.retiring.append(sequence) catch aegis.assert.never("those told and those to tell fit together");
}

/// Whether a datagram that ends in `last` is a stateless reset: the token of an id that is sent to. Those of ids that
/// were not used yet, or no longer are, are not looked at (§10.3.1).
pub fn isReset(ids: *const PeerIds, last: *const [ResetToken.len]u8) bool {
    for (ids.entries.constItems()) |*entry| {
        if (!entry.is_used) continue;
        const token = if (entry.token) |*token| token else continue;
        if (token.matches(last)) return true;
    }
    return false;
}
