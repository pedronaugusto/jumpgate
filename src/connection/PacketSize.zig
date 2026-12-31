//! How large a packet the path carries (RFC 9000 §14.3, RFC 8899). Every path carries 1200 bytes. What it carries beyond is
//! found by padded packets that hold nothing anybody needs, the largest first: most paths carry it, and then one packet was
//! the whole cost. Only a size that arrived is used.
//!
//! A path may change and swallow what it carried before, and most tell nobody. That is noticed by the losses: rounds in
//! which larger packets were lost and none as large came through.
const std = @import("std");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Strikes = @import("Strikes.zig");
const Instant = time.Instant;
const Span = time.Span;

/// What every path carries.
pub const least = wire.packet.min_initial_datagram;
/// The largest there is room for: what is left of Ethernet's 1500 bytes behind the headers of IPv4 and UDP.
pub const most = 1472;
/// The same behind IPv6's.
pub const most_over_ip6 = 1452;

/// How often a size is tried before the path is taken not to carry it (MAX_PROBES).
const max_tries = 3;
/// The search ends once the size used is so close to one the path does not carry.
const precision = 32;
/// After so long a path that did not carry the largest size is asked again (PMTU_RAISE_TIMER).
const raise_after: Span = .literal("600s");
/// After larger packets were swallowed the first question waits so long, and each later one twice as long as the last.
const first_pause: Span = .literal("5s");

/// The size of the packets that are sent.
proven: u16 = least,
/// The largest size that is of use: what this end's settings, the peer and the address allow.
ceiling: u16 = least,
/// The smallest size the path was found not to carry. Null: the ceiling is the next to be tried.
refused: ?u16 = null,
/// The packet that asks, while nobody knows what became of it.
probe: ?Probe = null,
/// How often its size was lost.
tries: u8 = 0,
/// Before this moment nothing is asked.
next_at: Instant = .epoch,
pause: Span = first_pause,
strikes: Strikes = .{},
/// The smallest size lost in them.
struck: u16 = 0,
/// Packets before this one went before the size fell, and say nothing any more.
since: u62 = 0,

const PacketSize = @This();

const Probe = struct { number: u62, size: u16 };

/// Sizes up to `ceiling` are of use from here on.
pub fn allow(size: *PacketSize, ceiling: u16) void {
    size.ceiling = std.math.clamp(ceiling, least, most);
}

/// Nothing is known of the path any more. `next` is the number of the first packet that takes the new one.
pub fn restart(size: *PacketSize, next: u62) void {
    const ceiling = size.ceiling;
    size.* = .{ .ceiling = ceiling, .since = next };
}

/// The size of the packet that asks now. Null: none does.
pub fn wanted(size: *const PacketSize, now: Instant) ?u16 {
    if (size.proven >= size.ceiling or size.probe != null or !time.isDue(size.next_at, now)) return null;
    const refused = size.refused orelse return size.ceiling;
    return size.proven + (refused - size.proven) / 2;
}

/// It went.
pub fn asked(size: *PacketSize, number: u62, len: u16) void {
    size.probe = .{ .number = number, .size = len };
}

/// A packet of `len` bytes was acknowledged. Returns whether larger ones go from here on.
pub fn acknowledged(size: *PacketSize, now: Instant, number: u62, len: u32) bool {
    if (len <= least or number < size.since) return false;
    if (len >= size.struck) size.strikes.clear(number);
    if (size.probe) |probe| if (probe.number == number) {
        size.probe = null;
    };
    if (len <= size.proven or len > size.ceiling) return false;
    size.proven = @intCast(len); // safe: at most the ceiling
    size.tries = 0;
    // The path was found not to carry it, and does: it has changed.
    if (size.refused) |refused| if (refused <= size.proven) {
        size.refused = null;
    };
    size.settle(now);
    return true;
}

/// A packet of `len` bytes was lost, and `next` is the number to be sent next. `is_beyond`: it was larger than what was
/// proven when it went. Returns whether only the smallest go from here on.
pub fn lost(size: *PacketSize, now: Instant, number: u62, len: u32, is_beyond: bool, next: u62) bool {
    if (len <= least or number < size.since) return false;
    if (is_beyond) {
        const probe = size.probe orelse return false;
        if (probe.number == number) size.refuse(now, probe.size);
        return false;
    }
    const small: u16 = @intCast(len); // safe: at most what was proven when it went
    size.struck = if (size.strikes.count == 0) small else @min(size.struck, small);
    if (!size.strikes.add(number, next)) return false;
    const pause = size.pause;
    size.restart(next);
    size.next_at = now.saturatingAdd(pause);
    size.pause = time.shorter(pause.saturatingMul(2), raise_after);
    return true;
}

/// The packet that asked was lost.
fn refuse(size: *PacketSize, now: Instant, len: u16) void {
    size.probe = null;
    size.tries += 1;
    if (size.tries < max_tries) return;
    size.tries = 0;
    // Another packet, as large as a datagram in it, may have shown meanwhile that it is carried.
    if (len <= size.proven) return;
    size.refused = len;
    size.settle(now);
}

/// Ends the search where the next size would gain too little. Later it begins anew, at the top.
fn settle(size: *PacketSize, now: Instant) void {
    const refused = size.refused orelse return;
    if (refused - size.proven > precision) return;
    size.refused = null;
    size.next_at = now.saturatingAdd(raise_after);
}
