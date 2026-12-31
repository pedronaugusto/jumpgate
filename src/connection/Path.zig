//! One way to the peer (RFC 9000 §8 and §9), from a socket of this end's to an address of its: what came from there and
//! went there until the address is proven, the challenges of the peer's that are to be answered there, and this end's own.
const std = @import("std");
const aegis = @import("aegis");
const LocalIds = @import("LocalIds.zig");
const PacketSize = @import("PacketSize.zig");
const PeerIds = @import("PeerIds.zig");
const time = @import("time.zig");
const Parameters = @import("../wire.zig").Parameters;
const Instant = time.Instant;
const IpAddress = std.Io.net.IpAddress;
const Span = time.Span;

/// How many PATH_CHALLENGE frames of one packet are answered, and how many wait to be. A peer sends one in a packet
/// (§8.2.1), so only a flood meets either bound.
const max_challenges_of_packet = 8;
const max_challenges = 32;
/// The least time between two challenges. The way to a new address may be longer than the last one was, and may be dark for
/// a moment while a phone changes its network.
pub const least_wait: Span = .literal("50ms");
/// The least room a datagram is begun in: a short header, an ACK or a challenge, and the tag.
pub const least_datagram = 96;

/// What a PATH_CHALLENGE has, and its answer brings back.
pub const Data = [8]u8;

/// The socket of this end's a path goes by: its number, which the caller gives it, and what it can do.
pub const Way = struct {
    number: u8 = 0,
    /// As `Settings.packet_ceiling` and `Settings.marks` have it for the first one.
    packet_ceiling: u16 = PacketSize.least,
    marks: bool = false,
};

/// This end asks whether the peer is there. It goes on asking, more and more slowly, until an answer comes or it is over.
pub const Check = struct {
    asked: aegis.bounded.Array(Asked, 6) = .init,
    /// When the next challenge goes. Null: no more do.
    next_at: ?Instant,
    wait: Span,
    /// When the peer is taken not to be there.
    until: Instant,

    /// What one asked to have back, when it went, and whether its datagram was a full one.
    const Asked = struct { data: Data, at: Instant, is_full: bool };
};

address: IpAddress,
way: Way = .{},
/// The numbers of the id the peer is sent to by here, and of this end's that it sends to. No two paths have the same, but
/// where the peer changed neither, as behind a router that gave it another port (§9.5). Null where the peer gave this end
/// no id for the path: then nothing goes there.
peer_id: ?PeerIds.Number = .first,
local_id: LocalIds.Number = .first,
/// The bytes of the datagrams that came and went, counted until the address is proven.
received: u64 = 0,
sent: u64 = 0,
/// Whether the peer is known to be there. This end sends three times what came until then (§8.1, §9.3.1).
is_validated: bool = false,
/// Whether what `Recovery` knows holds for the way there: how long it takes, and how much it carries.
is_measured: bool = false,
/// How long the answer to a challenge took, the last that came. What a new way is taken to need until it is measured (RFC
/// 9002 §6.2.2). Null before.
trip: ?Span = null,
/// When a packet of the peer's came from there last, and when it was last asked.
heard_at: Instant = .epoch,
asked_at: ?Instant = null,
/// What each PATH_CHALLENGE asks to have back, the oldest first, and how many the packet that is read had.
challenges: aegis.bounded.Ring(Data, max_challenges) = .init,
challenged: usize = 0,
check: ?Check = null,

const Path = @This();

/// Whether it goes from this end's socket `number` to `address`.
pub fn isAt(path: *const Path, address: *const IpAddress, number: u8) bool {
    return path.way.number == number and path.address.eql(address);
}

/// Takes a PATH_CHALLENGE. Past the bounds it has no answer.
pub fn challenge(path: *Path, data: Data) void {
    path.challenged += 1;
    if (path.challenged > max_challenges_of_packet or path.challenges.isFull()) return;
    path.challenges.push(data) catch aegis.assert.never("it is not full");
}

/// The oldest challenge that waits for its answer. `answered` takes it off.
pub fn toAnswer(path: *const Path) ?Data {
    var waiting = path.challenges.constIterator();
    return (waiting.next() orelse return null).*;
}

pub fn answered(path: *Path) void {
    _ = path.challenges.pop();
}

/// How many bytes may go.
pub fn budget(path: *const Path) u64 {
    if (path.is_validated) return std.math.maxInt(u64);
    return path.received *| 3 -| path.sent;
}

/// A datagram of `len` bytes went.
pub fn spend(path: *Path, len: usize) void {
    if (!path.is_validated) path.sent += len;
}

/// Begins to ask, or goes on with it. `wait` is how long the first answer is waited for before it is asked again, 50 ms at
/// least, and `until` when it is given up. However often this is called, the challenges stay so far apart (§8.2.1).
pub fn ask(path: *Path, now: Instant, wait: Span, until: Instant) void {
    if (path.check) |*check| if (!time.isDue(check.until, now)) return;
    const apart = time.longer(wait, least_wait);
    var next = now;
    if (path.asked_at) |last| {
        const due = last.saturatingAdd(apart);
        if (due.compare(now) == .gt) next = due;
    }
    path.check = .{ .next_at = next, .wait = apart, .until = until };
}

/// Whether a challenge is to go now.
pub fn isAskDue(path: *const Path, now: Instant) bool {
    const check = if (path.check) |*check| check else return false;
    return time.isPast(check.next_at, now) and path.canAsk();
}

/// Whether a datagram can go there now: the peer gave an id for the path, and sent enough from there.
fn canAsk(path: *const Path) bool {
    return path.peer_id != null and path.budget() >= least_datagram;
}

/// A challenge went, in a datagram that was full or not.
pub fn noteAsked(path: *Path, now: Instant, data: Data, is_full: bool) void {
    path.asked_at = now;
    const check = &path.check.?;
    check.asked.append(.{ .data = data, .at = now, .is_full = is_full }) catch aegis.assert.never("none is due once there is no room");
    const next = now.saturatingAdd(check.wait);
    check.wait = check.wait.saturatingMul(2);
    check.next_at = if (check.asked.isFull() or next.compare(check.until) != .lt) null else next;
}

/// What a PATH_RESPONSE shows.
pub const Shown = enum { nothing, is_there, is_there_and_wide };

/// Asks no more, but still takes an answer that is on its way.
pub fn rest(path: *Path) void {
    if (path.check) |*check| check.next_at = null;
}

/// Takes the answer to one of this end's challenges. That the path carries full datagrams is shown by a full one alone
/// (§8.2.3).
pub fn hear(path: *Path, now: Instant, data: *const Data) Shown {
    const check = if (path.check) |*check| check else return .nothing;
    for (check.asked.constItems()) |*asked| {
        if (!std.mem.eql(u8, &asked.data, data)) continue;
        path.trip = time.between(asked.at, now);
        return if (asked.is_full) .is_there_and_wide else .is_there;
    }
    return .nothing;
}

/// When this end's asking has something to do. One that has to wait for the peer's bytes, or an id, is not waited for.
pub fn deadline(path: *const Path) ?Instant {
    const check = if (path.check) |*check| check else return null;
    return if (path.canAsk()) time.earliest(check.next_at, check.until) else check.until;
}

/// The address a server prefers that a client can go to whose server is at `here`: of the same family (§9.6.3), as the
/// client's socket may have no other. Null where there is none, or it is no other address.
pub fn preferredFrom(here: *const IpAddress, preferred: *const Parameters.PreferredAddress) ?IpAddress {
    const address: IpAddress = if (here.* == .ip6 and !isMapped(&here.ip6.bytes))
        .{ .ip6 = preferred.ip6 orelse return null }
    else blk: {
        const ip4 = preferred.ip4 orelse return null;
        // A socket of IPv6 reaches one of IPv4 by an address that holds it.
        break :blk if (here.* == .ip4) .{ .ip4 = ip4 } else .{ .ip6 = .{ .bytes = mapped_prefix ++ ip4.bytes, .port = ip4.port } };
    };
    const is_nowhere = switch (address) {
        .ip4 => |*there| there.port == 0 or std.mem.allEqual(u8, &there.bytes, 0),
        .ip6 => |*there| there.port == 0 or std.mem.allEqual(u8, &there.bytes, 0) or (here.* == .ip6 and isMapped(&there.bytes) != isMapped(&here.ip6.bytes)),
    };
    return if (is_nowhere or address.eql(here)) null else address;
}

const mapped_prefix = @as([10]u8, @splat(0)) ++ [2]u8{ 0xff, 0xff };

fn isMapped(bytes: *const [16]u8) bool {
    return std.mem.startsWith(u8, bytes, &mapped_prefix);
}

/// Whether two addresses differ in the port alone: then it is the same way to the same machine (§9.4).
pub fn isSameHost(a: *const IpAddress, b: *const IpAddress) bool {
    var other = b.*;
    other.setPort(a.getPort());
    return a.eql(&other);
}
