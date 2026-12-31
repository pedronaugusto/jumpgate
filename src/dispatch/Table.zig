//! Which connection an id belongs to, and which one a reset token ends. The hash is keyed: a peer chooses its first id and
//! gives the tokens, and without the key it cannot choose them to fall together. An entry lies in what it stands for
//! and does not move.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const ConnectionId = wire.ConnectionId;
const ResetToken = wire.ResetToken;
const Allocator = std.mem.Allocator;
/// For what strangers choose: without the key nobody finds two that meet.
pub const Hash = std.hash.SipHash64(1, 3);

/// How many ids of ours one connection has at most: those its peer may send to, and those it gave up of late.
pub const max_ids = @import("../connection/LocalIds.zig").max_held;
/// The bytes of the hash's key.
pub const key_len = Hash.key_length;

/// How far a connection has come.
pub const Stage = enum {
    /// Not in the table.
    absent,
    /// A client's first packet came, and nobody has said what to do with it.
    waiting,
    /// Its handshake goes on.
    shaking,
    /// Both ends know that the handshake is done, or this end began the connection.
    settled,
};

/// Which counts of `Dispatch` an address is in: its own, and for IPv6 that of the 2^80 addresses around it, a /48.
pub const Crowd = struct { host: u16 = 0, site: ?u16 = null };

/// One connection, or what may become one.
pub const Entry = struct {
    /// Private: the table's.
    stage: Stage = .absent,
    /// Whether the client had shown that its address is its own when it came.
    is_proven: bool = false,
    /// Where it came from, as `Dispatch` counts it.
    crowd: Crowd = .{},
    /// Whether a task of the program's has the client, and it waits no more.
    is_taken: bool = false,
    /// Where the client sends until it has an id of ours. Kept to the connection's end: a late copy of its first packet
    /// is no new client.
    first: ?ConnectionId = null,
    /// Our ids.
    locals: aegis.bounded.Array(ConnectionId, max_ids) = .init,
    /// What the peer ends the connection with if it forgets it.
    reset: ?ResetToken = null,
};

const Context = struct {
    key: [key_len]u8,

    pub fn hash(c: Context, id: ConnectionId) u32 {
        return @truncate(Hash.toInt(id.slice(), &c.key));
    }

    pub fn eql(_: Context, a: ConnectionId, b: ConnectionId, _: usize) bool {
        return a.eql(&b);
    }
};

const TokenContext = struct {
    key: [key_len]u8,

    pub fn hash(c: TokenContext, token: ResetToken) u32 {
        return @truncate(Hash.toInt(&token.bytes, &c.key));
    }

    pub fn eql(_: TokenContext, a: ResetToken, b: ResetToken, _: usize) bool {
        return a.matches(&b.bytes);
    }
};

// Kept close together, without the marks of what was removed: connections come and go all the time.
ids: std.array_hash_map.Custom(ConnectionId, *Entry, Context, true) = .empty,
resets: std.array_hash_map.Custom(ResetToken, *Entry, TokenContext, true) = .empty,
key: [key_len]u8,

const Table = @This();

pub fn init(key: [key_len]u8) Table {
    return .{ .key = key };
}

pub fn deinit(table: *Table, gpa: Allocator) void {
    table.ids.deinit(gpa);
    table.resets.deinit(gpa);
    table.* = undefined;
}

fn context(table: *const Table) Context {
    return .{ .key = table.key };
}

fn tokenContext(table: *const Table) TokenContext {
    return .{ .key = table.key };
}

/// Whose id this is.
pub fn find(table: *const Table, id: *const ConnectionId) ?*Entry {
    return table.ids.getContext(id.*, table.context());
}

/// Whom a datagram ends that has these for its last bytes.
pub fn findReset(table: *const Table, last: *const [ResetToken.len]u8) ?*Entry {
    if (table.resets.count() == 0) return null;
    return table.resets.getContext(.{ .bytes = last.* }, table.tokenContext());
}

/// Makes `id` the entry's. False where it is somebody's already.
pub fn put(table: *Table, gpa: Allocator, id: *const ConnectionId, entry: *Entry) Allocator.Error!bool {
    const place = try table.ids.getOrPutContext(gpa, id.*, table.context());
    if (place.found_existing) return false;
    place.value_ptr.* = entry;
    return true;
}

pub fn remove(table: *Table, id: *const ConnectionId) void {
    _ = table.ids.swapRemoveContext(id.*, table.context());
}

/// Makes `token` the one that ends the entry's connection, in the place of the one before; null for none. A token two
/// peers gave stays with the first: whoever gives another's can only hurt itself.
pub fn watch(table: *Table, gpa: Allocator, entry: *Entry, token: ?ResetToken) Allocator.Error!void {
    const new = token orelse return table.unwatch(entry);
    if (entry.reset) |*old| if (old.matches(&new.bytes)) return;
    const place = try table.resets.getOrPutContext(gpa, new, table.tokenContext());
    if (place.found_existing) return;
    place.value_ptr.* = entry;
    table.unwatch(entry);
    entry.reset = new;
}

pub fn unwatch(table: *Table, entry: *Entry) void {
    if (entry.reset) |old| _ = table.resets.swapRemoveContext(old, table.tokenContext());
    entry.reset = null;
}
