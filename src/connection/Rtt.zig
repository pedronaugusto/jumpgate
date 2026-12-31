//! The round trip of a path (RFC 9002 §5): the newest, the smoothed one with its variation, and the least, with the
//! times that are reckoned from them.
const time = @import("time.zig");
const Instant = time.Instant;
const Span = time.Span;

/// What is taken for the round trip before the first is measured (RFC 9002 §6.2.2).
pub const initial: Span = .literal("333ms");
/// The finest a timer is set (RFC 9002 §6.1.2).
pub const granularity: Span = .literal("1ms");

latest: Span = initial,
smoothed: Span = initial,
/// Half of `initial`.
variation: Span = .literal("166500us"),
least: Span = initial,
/// Whether the next one is the least, whatever was measured before: the path is new.
is_least_old: bool = false,
/// When the first was measured. Null before.
since: ?Instant = null,

const Rtt = @This();

/// What is taken for the round trip of a new path before the first is measured: `initial`, or how long the answer to a
/// challenge took there, which is no measurement yet (RFC 9002 §6.2.2).
pub fn guess(trip: ?Span) Rtt {
    const taken = trip orelse return .{};
    return .{ .latest = taken, .smoothed = taken, .variation = time.scaled(taken, 1, 2), .least = taken };
}

/// Takes a round trip measured at `now`. `held` is how long the peer says it held its ACK back, already cut to the most
/// it may.
pub fn sample(rtt: *Rtt, now: Instant, measured: Span, held: Span) void {
    rtt.latest = measured;
    if (rtt.since == null) {
        rtt.* = .{ .latest = measured, .smoothed = measured, .variation = time.scaled(measured, 1, 2), .least = measured, .since = now };
        return;
    }
    // The least is of what was measured, never of what the peer says it held back (§5.2).
    rtt.least = if (rtt.is_least_old) measured else time.shorter(rtt.least, measured);
    rtt.is_least_old = false;
    const plausible = measured.compare(rtt.least.saturatingAdd(held)) != .lt;
    const adjusted = if (plausible) measured.saturatingSub(held) else measured;
    // The variation comes first, from the smoothed round trip as it was (erratum 7539).
    const apart = time.longer(rtt.smoothed.saturatingSub(adjusted), adjusted.saturatingSub(rtt.smoothed));
    rtt.variation = time.scaled(rtt.variation.saturatingMul(3).saturatingAdd(apart), 1, 4);
    rtt.smoothed = time.scaled(rtt.smoothed.saturatingMul(7).saturatingAdd(adjusted), 1, 8);
}

/// The path was dead for so long that it counts as a new one: its least round trip is measured anew (§5.2).
pub fn forgetLeast(rtt: *Rtt) void {
    rtt.is_least_old = true;
}

/// How long an ACK is waited for before a probe goes, without the peer's delay (§6.2.1).
pub fn probeTimeout(rtt: *const Rtt) Span {
    return rtt.smoothed.saturatingAdd(time.longer(rtt.variation.saturatingMul(4), granularity));
}

/// The longer of the newest and the smoothed one.
pub fn longest(rtt: *const Rtt) Span {
    return time.longer(rtt.smoothed, rtt.latest);
}

/// How long after it went a packet is lost where a later one was acknowledged (§6.1.2), on a path that keeps packets in
/// their order: nine eighths of a round trip. `Missing.delay` is for all others.
pub fn lossDelay(rtt: *const Rtt) Span {
    return time.longer(time.scaled(rtt.longest(), 9, 8), granularity);
}
