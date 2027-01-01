//! What servers gave a client's program so that it is believed at once the next time (RFC 9000 §8.1.3): a server that is
//! crowded asks everybody else to come again with proof of their address, a round trip more. `Connect.tokens` has one for all
//! connections of a program, and `save` and `load` carry it over the program's end.
//!
//! A token is offered once, the newest first, as whoever sees one twice knows it for the same client. It holds for the
//! address the client had: from another it is as good as none, and does no harm. And it holds for the version of QUIC its
//! connection had, and is offered in no other (RFC 9369 §5). Any number of tasks may use this at once.
const std = @import("std");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const State = @import("../connection/State.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

/// The longest token that is kept.
pub const max_len = State.max_token;
/// How many are kept of one server: for as many connections at once.
const each = 4;
/// What `save` begins with. Another form begins with another: 1 was that of version 0.1, without QUIC's version.
const form = 2;

pub const Options = struct {
    /// How many there are in all. Past it the oldest goes. Each has some 550 bytes.
    max_entries: u16 = 64,
};

const Entry = struct {
    /// Null where the place is free.
    server: ?IpAddress = null,
    /// The version of the connection it came on.
    version: wire.SpokenVersion = .v1,
    /// Which was put in later.
    order: u64 = 0,
    len: usize = 0,
    bytes: [max_len]u8 = undefined,

    /// Whether it is for an attempt at `server` in `version`.
    fn isFor(entry: *const Entry, server: *const IpAddress, version: wire.SpokenVersion) bool {
        const theirs = if (entry.server) |*theirs| theirs else return false;
        return entry.version == version and theirs.eql(server);
    }
};

const Table = struct {
    entries: []Entry,
    next: u64 = 0,

    /// The place for one more of `server`'s: its oldest where it has as many as it may, else a free one, or the oldest of all.
    fn placeFor(table: *const Table, server: *const IpAddress) ?*Entry {
        var many: usize = 0;
        var own: ?*Entry = null;
        var any: ?*Entry = null;
        for (table.entries) |*entry| {
            const theirs = if (entry.server) |*found| found else {
                if (any == null or any.?.server != null) any = entry;
                continue;
            };
            if (any == null or (any.?.server != null and entry.order < any.?.order)) any = entry;
            if (!theirs.eql(server)) continue;
            many += 1;
            if (own == null or entry.order < own.?.order) own = entry;
        }
        return if (many >= each) own else any;
    }

    fn put(table: *Table, server: *const IpAddress, version: wire.SpokenVersion, token: []const u8) void {
        for (table.entries) |*entry| {
            if (entry.isFor(server, version) and std.mem.eql(u8, entry.bytes[0..entry.len], token)) return;
        }
        const place = table.placeFor(server) orelse return;
        place.server = server.*;
        place.version = version;
        place.order = table.next;
        place.len = token.len;
        @memcpy(place.bytes[0..token.len], token);
        table.next += 1;
    }
};

/// Private.
table: aegis.BlockingGuarded(Table),

const Tokens = @This();

/// All its memory is taken here.
pub fn init(gpa: Allocator, options: Options) Allocator.Error!Tokens {
    const entries = try gpa.alloc(Entry, options.max_entries);
    @memset(entries, .{});
    return .{ .table = .init(.{ .entries = entries }) };
}

/// No connection that was made with it is left.
pub fn deinit(tokens: *Tokens, gpa: Allocator) void {
    gpa.free(tokens.table.teardown().entries);
    tokens.* = undefined;
}

/// Keeps a token of the server that was dialled at `server`, from a connection that came to `version`. An endpoint does so
/// for its connections. One that is too long or here already is passed over.
pub fn put(tokens: *Tokens, io: Io, server: *const IpAddress, version: wire.SpokenVersion, token: []const u8) void {
    if (token.len == 0 or token.len > max_len) return;
    var guard = tokens.table.acquireUncancelable(io);
    defer guard.deinit(io);
    guard.value().put(server, version, token);
}

/// Takes the newest token of a server out that is good for a connection that begins in `version`, copied to `into`. Null where
/// there is none.
pub fn take(tokens: *Tokens, io: Io, server: *const IpAddress, version: wire.SpokenVersion, into: *[max_len]u8) ?[]const u8 {
    var guard = tokens.table.acquireUncancelable(io);
    defer guard.deinit(io);
    var newest: ?*Entry = null;
    for (guard.value().entries) |*entry| {
        if (entry.isFor(server, version) and (newest == null or entry.order > newest.?.order)) newest = entry;
    }
    const entry = newest orelse return null;
    entry.server = null;
    @memcpy(into[0..entry.len], entry.bytes[0..entry.len]);
    return into[0..entry.len];
}

/// How many there are.
pub fn count(tokens: *Tokens, io: Io) usize {
    var guard = tokens.table.acquireUncancelable(io);
    defer guard.deinit(io);
    var many: usize = 0;
    for (guard.value().entries) |*entry| many += @intFromBool(entry.server != null);
    return many;
}

/// Writes all there are, for `load` to read. They are no secrets that let anybody in, but tell which servers were visited.
pub fn save(tokens: *Tokens, io: Io, w: *Io.Writer) Io.Writer.Error!void {
    var guard = tokens.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const table = guard.value();
    try w.writeByte(form);
    // The oldest first, so that they come back in their order.
    var after: ?u64 = null;
    while (nextOf(table, after)) |entry| {
        after = entry.order;
        switch (entry.server.?) {
            .ip4 => |*ip| {
                try w.writeByte(4);
                try w.writeAll(&ip.bytes);
                try w.writeInt(u16, ip.port, .big);
            },
            .ip6 => |*ip| {
                try w.writeByte(6);
                try w.writeAll(&ip.bytes);
                try w.writeInt(u16, ip.port, .big);
            },
        }
        try w.writeInt(u32, @backingInt(entry.version.number()), .big);
        try w.writeInt(u16, @intCast(entry.len), .big); // safe: at most `max_len`
        try w.writeAll(entry.bytes[0..entry.len]);
    }
}

/// The oldest entry that is later than `after`.
fn nextOf(table: *const Table, after: ?u64) ?*const Entry {
    var found: ?*const Entry = null;
    for (table.entries) |*entry| {
        if (entry.server == null) continue;
        if (after) |last| if (entry.order <= last) continue;
        if (found == null or entry.order < found.?.order) found = entry;
    }
    return found;
}

pub const LoadError = error{
    /// They are not what `save` wrote, or another version of this library did.
    InvalidTokens,
};

/// Puts in what `save` wrote. After an error nothing was.
pub fn load(tokens: *Tokens, io: Io, bytes: []const u8) LoadError!void {
    var guard = tokens.table.acquireUncancelable(io);
    defer guard.deinit(io);
    // Read once to see whether it all can be.
    for ([_]?*Table{ null, guard.value() }) |into| {
        var r: Io.Reader = .fixed(bytes);
        readAll(&r, into) catch |err| switch (err) {
            error.EndOfStream, error.ReadFailed, error.InvalidTokens => return error.InvalidTokens,
        };
    }
}

fn readAll(r: *Io.Reader, into: ?*Table) (Io.Reader.Error || LoadError)!void {
    if (try r.takeByte() != form) return error.InvalidTokens;
    while (r.bufferedLen() > 0) {
        const server: IpAddress = switch (try r.takeByte()) {
            4 => .{ .ip4 = .{ .bytes = (try r.takeArray(4)).*, .port = try r.takeInt(u16, .big) } },
            6 => .{ .ip6 = .{ .bytes = (try r.takeArray(16)).*, .port = try r.takeInt(u16, .big) } },
            else => return error.InvalidTokens,
        };
        const number: wire.Version = @fromBackingInt(try r.takeInt(u32, .big));
        const version = number.spoken() orelse return error.InvalidTokens;
        const len = try r.takeInt(u16, .big);
        if (len == 0 or len > max_len) return error.InvalidTokens;
        const token = try r.take(len);
        if (into) |table| table.put(&server, version, token);
    }
}
