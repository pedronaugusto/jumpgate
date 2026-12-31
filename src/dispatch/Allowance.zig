//! How many answers may go to datagrams that belong to no connection: so many a second, and a second's worth at once.
const time = @import("../connection/time.zig");
const Instant = time.Instant;

/// How many a second.
rate: u32,
left: f64,
at: Instant,

const Allowance = @This();

pub fn init(now: Instant, rate: u32) Allowance {
    return .{ .rate = rate, .left = asFloat(rate), .at = now };
}

/// Whether one more may go now. It is counted.
pub fn take(allowance: *Allowance, now: Instant) bool {
    const earned = time.between(allowance.at, now).toSeconds(f64) * asFloat(allowance.rate);
    allowance.left = @min(allowance.left + earned, asFloat(allowance.rate));
    if (now.compare(allowance.at) == .gt) allowance.at = now;
    if (allowance.left < 1) return false;
    allowance.left -= 1;
    return true;
}

fn asFloat(rate: u32) f64 {
    return @floatFromInt(rate);
}
