//! How fast packets may leave (RFC 9002 §7.7): bytes are saved up at a rate, to a burst's worth, and a packet spends
//! its size.
const std = @import("std");
const time = @import("time.zig");
const Instant = time.Instant;

/// The packets that may leave at once after a pause.
const burst_packets = 10;
/// At a rate where ten packets last less than this, a burst is what goes in this time: no timer is set finer.
const burst_time: time.Span = .literal("1ms");

/// Bytes a second, and the bytes of a full packet.
pub const Pace = struct {
    rate: f64,
    packet: u64,
    /// The bytes that may leave at once, where the window's controller says so. Null: a burst as above.
    quantum: ?u64 = null,

    fn burst(pace: Pace) f64 {
        if (pace.quantum) |bytes| return asFloat(bytes);
        return @max(burst_packets * asFloat(pace.packet), pace.rate * burst_time.toSeconds(f64));
    }
};

/// What was saved, and when it was counted. Null: a full burst.
saved: ?struct { bytes: f64, at: Instant } = null,

const Pacer = @This();

fn available(pacer: *const Pacer, now: Instant, pace: Pace) f64 {
    const saved = pacer.saved orelse return pace.burst();
    return @min(pace.burst(), saved.bytes + pace.rate * time.between(saved.at, now).toSeconds(f64));
}

/// How many bytes are saved up.
pub fn holds(pacer: *const Pacer, now: Instant, pace: Pace) u64 {
    return @intFromFloat(std.math.clamp(pacer.available(now, pace), 0, 1 << 62)); // safe: cut to what fits
}

/// The most of a burst that `wanted` bytes ask for: more than half of one is never waited for.
fn needed(wanted: u64, pace: Pace) f64 {
    return @min(asFloat(wanted), pace.burst() / 2);
}

/// Whether `wanted` bytes are saved up.
pub fn has(pacer: *const Pacer, now: Instant, wanted: u64, pace: Pace) bool {
    return pacer.available(now, pace) >= needed(wanted, pace);
}

/// When `wanted` bytes will be.
pub fn readyAt(pacer: *const Pacer, now: Instant, wanted: u64, pace: Pace) Instant {
    const missing = needed(wanted, pace) - pacer.available(now, pace);
    if (missing <= 0) return now;
    return now.saturatingAdd(time.fromSeconds(missing / pace.rate));
}

/// A packet left. One that did not wait for the pacer may leave a debt.
pub fn spend(pacer: *Pacer, now: Instant, bytes: u64, pace: Pace) void {
    // Reckoned before `saved` is written: a literal is written field by field into the place it reads from.
    const left = pacer.available(now, pace) - asFloat(bytes);
    pacer.saved = .{ .bytes = left, .at = now };
}

fn asFloat(bytes: u64) f64 {
    return @floatFromInt(bytes);
}
