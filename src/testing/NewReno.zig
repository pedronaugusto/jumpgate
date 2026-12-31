//! The congestion window by NewReno, as RFC 9002 §7 and its appendix B have it: what the tests hold CUBIC against. It
//! answers the calls of `Cubic` that the tests make.
const time = @import("../connection/time.zig");
const Instant = time.Instant;
const Span = time.Span;

packet: u64,
window: u64,
threshold: ?u64 = null,
recovery: ?Instant = null,

const NewReno = @This();

pub fn init(packet: u64) NewReno {
    return .{ .packet = packet, .window = @min(10 * packet, @max(14720, 2 * packet)) };
}

fn isInRecovery(reno: *const NewReno, sent: Instant) bool {
    return time.isDue(sent, reno.recovery orelse return false);
}

pub fn acknowledged(reno: *NewReno, _: Instant, sent: Instant, bytes: u64, _: Span, is_full: bool) void {
    if (reno.isInRecovery(sent) or !is_full) return;
    const in_slow_start = if (reno.threshold) |threshold| reno.window < threshold else true;
    reno.window += if (in_slow_start) bytes else reno.packet * bytes / reno.window;
}

pub fn lost(reno: *NewReno, now: Instant, sent: Instant) bool {
    if (reno.isInRecovery(sent)) return false;
    reno.recovery = now;
    reno.threshold = reno.window / 2;
    reno.window = @max(reno.window / 2, 2 * reno.packet);
    return true;
}
