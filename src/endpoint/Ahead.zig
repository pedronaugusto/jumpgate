//! Early data that came before the first packet of its client, as a network brings them that lets datagrams overtake each
//! other (RFC 9001 §5.7). A few are kept, whoever sent them, and given to the client's connection where one begins. Without
//! room for one more the oldest goes: its client sends it again.
const std = @import("std");
const wire = @import("../wire.zig");
const Inbox = @import("Inbox.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

/// How many wait, whoever they are of, and the most bytes one has.
const most = 16;
const max_len = 1500;

const Place = struct {
    /// Where it went: the id its client's first packet goes to as well. Null while nothing is kept here.
    first: ?wire.ConnectionId = null,
    from: IpAddress = .{ .ip4 = .unspecified(0) },
    mark: wire.Mark = .none,
    len: usize = 0,
    bytes: [max_len]u8 = undefined,
};

places: []Place,
/// The place that is written next: the oldest.
next: usize = 0,

const Ahead = @This();

/// All its memory is taken here. An endpoint that meets no clients has no need of any.
pub fn init(gpa: Allocator, is_serving: bool) Allocator.Error!Ahead {
    const places = try gpa.alloc(Place, if (is_serving) most else 0);
    for (places) |*place| place.* = .{};
    return .{ .places = places };
}

pub fn deinit(ahead: *Ahead, gpa: Allocator) void {
    gpa.free(ahead.places);
    ahead.* = undefined;
}

/// Keeps a copy of a datagram that came from `from` and went to the id `first`, which nobody has.
pub fn keep(ahead: *Ahead, first: *const wire.ConnectionId, from: *const IpAddress, mark: wire.Mark, datagram: []const u8) void {
    if (ahead.places.len == 0 or datagram.len > max_len) return;
    const place = &ahead.places[ahead.next];
    ahead.next = (ahead.next + 1) % ahead.places.len;
    place.first = first.*;
    place.from = from.*;
    place.mark = mark;
    place.len = datagram.len;
    @memcpy(place.bytes[0..datagram.len], datagram);
}

/// Moves what came ahead of the client at `from`, whose first packet went to `first`, to its inbox, the oldest first.
/// Returns how many had no room there.
pub fn handTo(ahead: *Ahead, io: Io, gpa: Allocator, first: *const wire.ConnectionId, from: *const IpAddress, inbox: *Inbox) usize {
    var lost: usize = 0;
    for (0..ahead.places.len) |i| {
        const place = &ahead.places[(ahead.next + i) % ahead.places.len];
        const is_theirs = if (place.first) |*id| id.eql(first) and place.from.eql(from) else false;
        if (!is_theirs) continue;
        if (inbox.put(io, gpa, place.mark, place.bytes[0..place.len]) != .taken) lost += 1;
        place.first = null;
    }
    return lost;
}
